const crypto = require('crypto');
const fs = require('fs');
const db = require('../db');

const MAX_FIELD_LENGTH = 200;
const GENESIS_HASH = '0'.repeat(64);

// Any detail property matching these names is redacted so secrets never enter logs.
const SENSITIVE_KEY_PATTERN =
  /password|passwd|pwd|secret|token|code|totp|mfa_secret|cookie|sid|session|authorization|hash/i;

// Strips CR, LF, TAB, NUL, ANSI escapes and all C0/C1 control characters to prevent log injection.
function sanitiseLogString(value, maxLength = MAX_FIELD_LENGTH) {
  if (value === null || value === undefined) return null;
  const cleaned = String(value)
    .replace(/\x1B\[[0-9;]*[A-Za-z]/g, ' ')
    .replace(/[\x00-\x1F\x7F-\x9F]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  if (!cleaned) return null;
  // Scrub accidental Argon2 hashes or signed session cookie values even inside free-text messages.
  const scrubbed = cleaned
    .replace(/\$argon2[A-Za-z0-9$,.=+/-]+/g, '[REDACTED_HASH]')
    .replace(/rideshare\.sid=[^\s;]+/gi, 'rideshare.sid=[REDACTED]');
  return scrubbed.length > maxLength ? `${scrubbed.slice(0, maxLength)}...` : scrubbed;
}

function sanitiseDetails(details) {
  if (!details || typeof details !== 'object') return null;
  const clean = {};
  for (const [rawKey, rawVal] of Object.entries(details)) {
    const key = sanitiseLogString(rawKey, 64);
    if (!key) continue;
    if (SENSITIVE_KEY_PATTERN.test(key)) {
      clean[key] = '[REDACTED]';
    } else if (Array.isArray(rawVal)) {
      clean[key] = rawVal.slice(0, 10).map((item) => sanitiseLogString(item, 80));
    } else if (typeof rawVal === 'boolean' || typeof rawVal === 'number') {
      clean[key] = rawVal;
    } else if (rawVal !== undefined && rawVal !== null) {
      clean[key] = sanitiseLogString(rawVal, MAX_FIELD_LENGTH);
    }
  }
  return Object.keys(clean).length > 0 ? JSON.stringify(clean) : null;
}

function computeEntryHash(payload) {
  return crypto.createHash('sha256').update(JSON.stringify(payload)).digest('hex');
}

const insertEventTx = db.transaction((entry) => {
  const last = db.prepare('SELECT entry_hash FROM security_events ORDER BY id DESC LIMIT 1').get();
  const prevHash = last ? last.entry_hash : GENESIS_HASH;
  const entryHash = computeEntryHash({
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
       (created_at, event_type, actor_id, actor_role, ip, method, path, target_type, target_id, outcome, details, prev_hash, entry_hash)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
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

  return { prevHash, entryHash };
});

function logSecurityEvent(req, { event, outcome = 'info', actor = null, targetType = null, targetId = null, details = null }) {
  try {
    const resolvedActor = actor || (req && req.user) || null;
    const entry = {
      createdAt: new Date().toISOString(),
      eventType: sanitiseLogString(event, 64) || 'UNKNOWN_EVENT',
      actorId: resolvedActor && Number.isInteger(resolvedActor.id) ? resolvedActor.id : null,
      actorRole: resolvedActor ? sanitiseLogString(resolvedActor.role, 32) : null,
      ip: req ? sanitiseLogString(req.ip || (req.socket && req.socket.remoteAddress), 64) : null,
      method: req ? sanitiseLogString(req.method, 16) : null,
      path: req ? sanitiseLogString(req.baseUrl ? `${req.baseUrl}${req.path}` : req.path, 160) : null,
      targetType: sanitiseLogString(targetType, 32),
      targetId: targetId !== null && targetId !== undefined ? sanitiseLogString(String(targetId), 64) : null,
      outcome: sanitiseLogString(outcome, 32) || 'info',
      details: sanitiseDetails(details),
    };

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
  } catch (logErr) {
    // Logging failures must never crash user requests or leak internals.
    process.stderr.write('[SECURITY_LOG_FAILURE] Unable to persist security event\n');
  }
}

function verifyAuditChain() {
  const rows = db.prepare('SELECT * FROM security_events ORDER BY id ASC').all();
  let expectedPrev = GENESIS_HASH;
  for (const row of rows) {
    if (row.prev_hash !== expectedPrev) {
      return { valid: false, count: rows.length, brokenAtId: row.id };
    }
    const recomputed = computeEntryHash({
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
      return { valid: false, count: rows.length, brokenAtId: row.id };
    }
    expectedPrev = row.entry_hash;
  }
  return { valid: true, count: rows.length, brokenAtId: null };
}

module.exports = {
  sanitiseLogString,
  sanitiseDetails,
  logSecurityEvent,
  verifyAuditChain,
};
