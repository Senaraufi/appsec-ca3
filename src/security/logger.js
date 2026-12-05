const crypto = require('crypto');
const fs = require('fs');
const db = require('../db');

const MAX_FIELD_LENGTH = 200;
const GENESIS_HASH = '0'.repeat(64);

const LOG_THROTTLE_WINDOW_MS = Number(process.env.LOG_THROTTLE_WINDOW_MS) || 60 * 1000;
const LOG_THROTTLE_MAX = Number(process.env.LOG_THROTTLE_MAX) || 15;
// NEW: Cap on throttled event types across all IPs combined per window (distributed flood protection).
const LOG_GLOBAL_MAX = Number(process.env.LOG_GLOBAL_MAX) || 200;
const MAX_THROTTLE_BUCKETS = 5000;

// High-impact state changes and account lockouts are never dropped by flood throttling.
const NEVER_THROTTLE_EVENTS = new Set([
  'AUTH_ACCOUNT_LOCKOUT',
  'USER_ROLE_CHANGED',
  'USER_DELETED',
  'RIDE_DELETED',
  'VEHICLE_DELETED',
  'ADMIN_LAST_ADMIN_PROTECTED',
  'USER_PASSWORD_CHANGED',
  'USER_MFA_ENABLED',
  'USER_MFA_DISABLED',
  'SESSION_REVOKE_ALL',
  'SERVER_ERROR',
  'LOG_RATE_LIMITED',
]);

const throttleBuckets = new Map();
const globalBuckets = new Map(); // NEW

// Any detail property matching these names is redacted so secrets never enter logs.
const SENSITIVE_KEY_PATTERN =
  /password|passwd|pwd|secret|token|code|totp|mfa_secret|cookie|sid|session|authorization|hash/i;

function getAuditKey() {
  const baseSecret = process.env.AUDIT_SECRET || process.env.SESSION_SECRET || '';
  return crypto.createHmac('sha256', baseSecret).update('rideshare-audit-hmac-v2').digest();
}

function getSealPath() {
  return db && db.name && db.name !== ':memory:' ? `${db.name}.seal` : null;
}

function computeSealMac(count, headHash) {
  return crypto.createHmac('sha256', getAuditKey()).update(`seal:${count}:${headHash}`).digest('hex');
}

function writeSeal(count, headHash) {
  const sealPath = getSealPath();
  if (!sealPath) return;
  const payload = JSON.stringify({ count, headHash, mac: computeSealMac(count, headHash) });
  fs.writeFileSync(sealPath, payload, 'utf8');
}

function readSeal() {
  const sealPath = getSealPath();
  if (!sealPath || !fs.existsSync(sealPath)) return null;
  try {
    return JSON.parse(fs.readFileSync(sealPath, 'utf8'));
  } catch {
    return { corrupted: true };
  }
}

// Strips ASCII C0/C1 controls, ANSI escapes, Unicode line/paragraph separators (U+2028/U+2029),
// and Unicode invisible/BiDi format controls (\p{Cf}, e.g. U+202E RLO, U+200B ZWSP) to prevent log injection & spoofing.
function sanitiseLogString(value, maxLength = MAX_FIELD_LENGTH) {
  if (value === null || value === undefined) return null;
  const cleaned = String(value)
    .replace(/\x1B\[[0-9;]*[A-Za-z]/g, ' ')
    .replace(/[\p{Cc}\p{Cf}\u2028\u2029]+/gu, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  if (!cleaned) return null;
  // Scrub accidental Argon2 hashes, TOTP otpauth URIs, or signed session cookie values even inside free-text messages.
  const scrubbed = cleaned
    .replace(/\$argon2[A-Za-z0-9$,.=+/-]+/g, '[REDACTED_HASH]')
    .replace(/otpauth:\/\/[^\s"']+/gi, 'otpauth://[REDACTED]')
    .replace(/rideshare\.sid=[^\s;]+/gi, 'rideshare.sid=[REDACTED]');
  return scrubbed.length > maxLength ? `${scrubbed.slice(0, maxLength)}...` : scrubbed;
}

function sanitiseDetailValue(rawVal, depth = 0) {
  if (rawVal === null || rawVal === undefined) return undefined;
  if (typeof rawVal === 'boolean' || typeof rawVal === 'number') return rawVal;
  if (Array.isArray(rawVal)) {
    return rawVal.slice(0, 10).map((item) => (depth < 2 ? sanitiseDetailValue(item, depth + 1) : '[TRUNCATED]'));
  }
  if (typeof rawVal === 'object') {
    if (depth >= 2) return '[NESTED_OBJECT]';
    const nested = {};
    for (const [k, v] of Object.entries(rawVal)) {
      const cleanKey = sanitiseLogString(k, 64);
      if (!cleanKey) continue;
      nested[cleanKey] = SENSITIVE_KEY_PATTERN.test(cleanKey) ? '[REDACTED]' : sanitiseDetailValue(v, depth + 1);
    }
    return nested;
  }
  return sanitiseLogString(rawVal, MAX_FIELD_LENGTH);
}

function sanitiseDetails(details) {
  if (!details || typeof details !== 'object' || Array.isArray(details)) return null;
  const clean = sanitiseDetailValue(details, 0);
  return clean && Object.keys(clean).length > 0 ? JSON.stringify(clean) : null;
}

// V2-02: Keyed HMAC-SHA256 bound to row sequence ID so someone with SQLite file access alone
// cannot edit rows and recompute a valid chain without the server's secret key.
function computeEntryHash(payload) {
  return crypto.createHmac('sha256', getAuditKey()).update(JSON.stringify(payload)).digest('hex');
}

// NEW
// V2-03: Global per-event-type cap across all IPs combined, so a distributed flood (e.g. a botnet
// spread over many IPs, each staying under the per-IP limit) still cannot flood the log.
// Only called after the per-IP check passes. Returns 'allow', 'emit_summary_global' (first overflow in window), or 'drop'.
function checkGlobalThrottle(eventType) {
  const now = Date.now();
  let bucket = globalBuckets.get(eventType);
  if (!bucket || now - bucket.windowStart >= LOG_THROTTLE_WINDOW_MS) {
    bucket = { windowStart: now, count: 0 };
    globalBuckets.set(eventType, bucket);
  }
  bucket.count += 1;
  if (bucket.count <= LOG_GLOBAL_MAX) return 'allow';
  if (bucket.count === LOG_GLOBAL_MAX + 1) return 'emit_summary_global';
  return 'drop';
}

// V2-03: Per-(IP + event_type) sliding-window throttle to prevent scanner/attacker log flooding.
// Returns 'allow', 'emit_summary' (first overflow in window), 'emit_summary_global', or 'drop'.
function checkThrottle(ip, eventType) {
  if (NEVER_THROTTLE_EVENTS.has(eventType)) return 'allow';
  const now = Date.now();
  const bucketKey = `${ip || 'unknown'}|${eventType}`;
  let bucket = throttleBuckets.get(bucketKey);

  if (!bucket || now - bucket.windowStart >= LOG_THROTTLE_WINDOW_MS) {
    if (!bucket && throttleBuckets.size >= MAX_THROTTLE_BUCKETS) {
      for (const [k, v] of throttleBuckets) {
        if (now - v.windowStart >= LOG_THROTTLE_WINDOW_MS) throttleBuckets.delete(k);
      }
      if (throttleBuckets.size >= MAX_THROTTLE_BUCKETS) throttleBuckets.clear();
    }
    bucket = { windowStart: now, count: 0 };
    throttleBuckets.set(bucketKey, bucket);
  }

  // CHANGED: per-IP check first, then the all-IPs cap for events that passed it.
  bucket.count += 1;
  if (bucket.count > LOG_THROTTLE_MAX) {
    return bucket.count === LOG_THROTTLE_MAX + 1 ? 'emit_summary' : 'drop';
  }
  return checkGlobalThrottle(eventType);
}

const insertEventTx = db.transaction((entry) => {
  const last = db.prepare('SELECT id, entry_hash FROM security_events ORDER BY id DESC LIMIT 1').get();
  const seq = last ? last.id + 1 : 1;
  const prevHash = last ? last.entry_hash : GENESIS_HASH;
  const entryHash = computeEntryHash({
    seq,
    prevHash,
    createdAt: entry.createdAt,
    eventType: entry.eventType,
    actorId: entry.actorId,
    actorRole: entry.actorRole,
    ip: entry.ip,
    method: entry.method,
    path: entry.path,
    targetType: entry.targetType,
    targetId: entry.targetId,
    outcome: entry.outcome,
    details: entry.details,
  });

  db.prepare(
    `INSERT INTO security_events
       (id, created_at, event_type, actor_id, actor_role, ip, method, path, target_type, target_id, outcome, details, prev_hash, entry_hash)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    seq,
    entry.createdAt,
    entry.eventType,
    entry.actorId,
    entry.actorRole,
    entry.ip,
    entry.method,
    entry.path,
    entry.targetType,
    entry.targetId,
    entry.outcome,
    entry.details,
    prevHash,
    entryHash
  );

  writeSeal(seq, entryHash);
  return { seq, prevHash, entryHash };
});

function persistAndEmit(entry) {
  const { entryHash } = insertEventTx(entry);

  const recordLine = JSON.stringify({
    ts: entry.createdAt,
    event: entry.eventType,
    outcome: entry.outcome,
    actorId: entry.actorId,
    actorRole: entry.actorRole,
    ip: entry.ip,
    method: entry.method,
    path: entry.path,
    targetType: entry.targetType,
    targetId: entry.targetId,
    details: entry.details ? JSON.parse(entry.details) : undefined,
    hash: entryHash.slice(0, 16),
  });

  if (process.env.SECURITY_LOG_PATH) {
    fs.appendFileSync(process.env.SECURITY_LOG_PATH, `${recordLine}\n`, 'utf8');
  }
  if (process.env.SECURITY_LOG_STDOUT !== 'false') {
    process.stdout.write(`[SECURITY] ${recordLine}\n`);
  }
}

function logSecurityEvent(req, { event, outcome = 'info', actor = null, targetType = null, targetId = null, details = null }) {
  try {
    const resolvedActor = actor || (req && req.user) || null;
    const eventType = sanitiseLogString(event, 64) || 'UNKNOWN_EVENT';
    const ip = req ? sanitiseLogString(req.ip || (req.socket && req.socket.remoteAddress), 64) : null;

    const throttleDecision = checkThrottle(ip, eventType);
    if (throttleDecision === 'drop') return;

    // CHANGED: handles both the per-IP and the global overflow summary.
    if (throttleDecision === 'emit_summary' || throttleDecision === 'emit_summary_global') {
      const isGlobal = throttleDecision === 'emit_summary_global';
      persistAndEmit({
        createdAt: new Date().toISOString(),
        eventType: 'LOG_RATE_LIMITED',
        actorId: resolvedActor && Number.isInteger(resolvedActor.id) ? resolvedActor.id : null,
        actorRole: resolvedActor ? sanitiseLogString(resolvedActor.role, 32) : null,
        ip,
        method: req ? sanitiseLogString(req.method, 16) : null,
        path: req ? sanitiseLogString(req.baseUrl ? `${req.baseUrl}${req.path}` : req.path, 160) : null,
        targetType: null,
        targetId: null,
        outcome: 'throttled',
        details: sanitiseDetails({
          throttledEvent: eventType,
          scope: isGlobal ? 'global' : 'per_ip',
          limitPerWindow: isGlobal ? LOG_GLOBAL_MAX : LOG_THROTTLE_MAX,
          windowSeconds: Math.round(LOG_THROTTLE_WINDOW_MS / 1000),
        }),
      });
      return;
    }

    persistAndEmit({
      createdAt: new Date().toISOString(),
      eventType,
      actorId: resolvedActor && Number.isInteger(resolvedActor.id) ? resolvedActor.id : null,
      actorRole: resolvedActor ? sanitiseLogString(resolvedActor.role, 32) : null,
      ip,
      method: req ? sanitiseLogString(req.method, 16) : null,
      path: req ? sanitiseLogString(req.baseUrl ? `${req.baseUrl}${req.path}` : req.path, 160) : null,
      targetType: sanitiseLogString(targetType, 32),
      targetId: targetId !== null && targetId !== undefined ? sanitiseLogString(String(targetId), 64) : null,
      outcome: sanitiseLogString(outcome, 32) || 'info',
      details: sanitiseDetails(details),
    });
  } catch (logErr) {
    // Logging failures must never crash user requests or leak internals.
    process.stderr.write('[SECURITY_LOG_FAILURE] Unable to persist security event\n');
  }
}

function verifyAuditChain() {
  const rows = db.prepare('SELECT * FROM security_events ORDER BY id ASC').all();
  let expectedPrev = GENESIS_HASH;
  let expectedSeq = 1;

  for (const row of rows) {
    // Detects head or middle row deletions (sequence gap).
    if (row.id !== expectedSeq) {
      return { valid: false, count: rows.length, brokenAtId: expectedSeq, reason: 'missing_sequence' };
    }
    if (row.prev_hash !== expectedPrev) {
      return { valid: false, count: rows.length, brokenAtId: row.id, reason: 'prev_hash_mismatch' };
    }
    const recomputed = computeEntryHash({
      seq: row.id,
      prevHash: row.prev_hash,
      createdAt: row.created_at,
      eventType: row.event_type,
      actorId: row.actor_id,
      actorRole: row.actor_role,
      ip: row.ip,
      method: row.method,
      path: row.path,
      targetType: row.target_type,
      targetId: row.target_id,
      outcome: row.outcome,
      details: row.details,
    });
    if (row.entry_hash !== recomputed) {
      return { valid: false, count: rows.length, brokenAtId: row.id, reason: 'hmac_mismatch' };
    }
    expectedPrev = row.entry_hash;
    expectedSeq += 1;
  }

  // Detects tail-row deletion or full-table wipe against the HMAC-signed head seal.
  const seal = readSeal();
  if (seal) {
    if (seal.corrupted) {
      return { valid: false, count: rows.length, brokenAtId: rows.length + 1, reason: 'seal_corrupted' };
    }
    const expectedSealMac = computeSealMac(seal.count, seal.headHash);
    const macA = Buffer.from(String(seal.mac || ''));
    const macB = Buffer.from(expectedSealMac);
    if (macA.length !== macB.length || !crypto.timingSafeEqual(macA, macB)) {
      return { valid: false, count: rows.length, brokenAtId: rows.length + 1, reason: 'seal_tampered' };
    }
    if (rows.length !== seal.count || (rows.length > 0 && rows[rows.length - 1].entry_hash !== seal.headHash)) {
      return { valid: false, count: rows.length, brokenAtId: rows.length + 1, reason: 'tail_truncated' };
    }
  }

  return { valid: true, count: rows.length, brokenAtId: null, reason: null };
}

module.exports = {
  sanitiseLogString,
  sanitiseDetails,
  logSecurityEvent,
  verifyAuditChain,
};