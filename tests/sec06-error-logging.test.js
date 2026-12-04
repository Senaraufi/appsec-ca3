const { test, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { startApp, currentCode, APP_DIR, PASSWORD } = require('./helper');

let app;
let logDir;

afterEach(async () => {
  if (app) await app.stop();
  app = null;
  if (logDir) fs.rmSync(logDir, { recursive: true, force: true });
  logDir = null;
});

async function startWithAuditFile() {
  logDir = fs.mkdtempSync(path.join(os.tmpdir(), 'rideshare-log-'));
  const logFile = path.join(logDir, 'security.jsonl');
  app = await startApp({ SECURITY_LOG_PATH: logFile, SECURITY_LOG_STDOUT: 'false' });
  return { logFile };
}

test('T-60 unhandled server errors return a generic 500 page with a correlation ID and no stack trace', async () => {
  await startWithAuditFile();
  app.addUser('driver@test.local', { role: 'driver' });
  const driver = app.client();
  await driver.login('driver@test.local');
  await driver.post('/driver/vehicle', { make: 'Toyota', model: 'Yaris', plate: '241-D-11111', colour: 'Red' });

  // Inject a database trigger to force a real unhandled runtime exception inside POST /driver/vehicle/delete
  app.db.exec(`
    CREATE TRIGGER force_db_failure BEFORE DELETE ON vehicles
    BEGIN
      SELECT RAISE(ABORT, 'SECRET_INTERNAL_SCHEMA_DETAIL_users_table');
    END;
  `);

  const crashRes = await driver.post('/driver/vehicle/delete');
  assert.equal(crashRes.status, 500);
  assert.ok(!crashRes.body.includes('<pre>'), 'raw <pre> stack page returned');
  assert.ok(!crashRes.body.includes('SECRET_INTERNAL_SCHEMA_DETAIL'), 'internal DB error message leaked');
  assert.ok(!crashRes.body.includes('driver.js'), 'server file path leaked in stack trace');
  const match = crashRes.body.match(/Reference:\s*([0-9a-f]{8})/i);
  assert.ok(match, 'expected generic error page with an 8-char correlation reference ID');

  // Correlation ID is recorded server-side in security_events
  const errEvent = app.db.prepare("SELECT * FROM security_events WHERE event_type = 'SERVER_ERROR'").get();
  assert.ok(errEvent);
  assert.ok(errEvent.details.includes(match[1]));
});

test('T-61 login failure/success, lockout, 403 denial, role change and deletes are recorded in security_events', async () => {
  await startWithAuditFile();
  app.addUser('rider@test.local', { role: 'rider' });
  app.addUser('lockvictim@test.local', { role: 'rider' });
  app.addUser('driver@test.local', { role: 'driver' });
  const { secret: adminSecret } = app.addUser('admin@test.local', { role: 'admin', mfa: true });

  // 5 wrong passwords -> AUTH_LOGIN_FAILURE + AUTH_ACCOUNT_LOCKOUT
  for (let i = 0; i < 5; i++) {
    await app.client().login('lockvictim@test.local', 'Wrong-Pass-9999');
  }

  // Successful rider login + 403 access denial on /admin + ride creation & deletion
  const rider = app.client();
  await rider.login('rider@test.local');
  assert.equal((await rider.get('/admin')).status, 403);
  const rideRes = await rider.post('/rides', { pickup: 'Temple Bar', dropoff: 'Dublin Airport' });
  await rider.post(`${rideRes.location}/delete`);

  // Driver vehicle add + delete
  const driver = app.client();
  await driver.login('driver@test.local');
  await driver.post('/driver/vehicle', { make: 'Ford', model: 'Focus', plate: '221-D-22222', colour: 'Blue' });
  await driver.post('/driver/vehicle/delete');

  // Admin MFA login + role change + user deletion
  const admin = app.client();
  await admin.login('admin@test.local');
  await admin.post('/login/mfa', { code: currentCode(adminSecret) });
  const driverId = app.user('driver@test.local').id;
  await admin.post(`/admin/users/${driverId}/role`, { role: 'rider', password: PASSWORD });
  const victimId = app.user('lockvictim@test.local').id;
  await admin.post(`/admin/users/${victimId}/delete`, { password: PASSWORD });

  const recorded = new Set(
    app.db.prepare('SELECT DISTINCT event_type FROM security_events').all().map((r) => r.event_type)
  );
  for (const requiredEvent of [
    'AUTH_LOGIN_FAILURE',
    'AUTH_ACCOUNT_LOCKOUT',
    'AUTH_LOGIN_SUCCESS',
    'AUTH_ACCESS_DENIED',
    'USER_ROLE_CHANGED',
    'USER_DELETED',
    'RIDE_DELETED',
    'VEHICLE_DELETED',
  ]) {
    assert.ok(recorded.has(requiredEvent), `Missing required security event: ${requiredEvent}`);
  }
});

test('T-62 passwords, MFA codes, TOTP secrets and session IDs never appear in logs', async () => {
  const { logFile } = await startWithAuditFile();
  const { secret } = app.addUser('admin@test.local', { role: 'admin', mfa: true });
  const wrongPw = 'Attempted-Secret-Pass-777!';

  await app.client().login('admin@test.local', wrongPw);
  const admin = app.client();
  await admin.login('admin@test.local', PASSWORD);
  const usedCode = currentCode(secret);
  await admin.post('/login/mfa', { code: usedCode });

  const sidValue = decodeURIComponent(admin.cookie.split('=')[1]);
  const passwordHash = app.user('admin@test.local').password;
  const dbDump = JSON.stringify(app.db.prepare('SELECT * FROM security_events').all());
  const fileDump = fs.existsSync(logFile) ? fs.readFileSync(logFile, 'utf8') : '';

  for (const sensitive of [PASSWORD, wrongPw, usedCode, secret, sidValue, passwordHash]) {
    assert.ok(!dbDump.includes(sensitive), `Sensitive value found in security_events DB: ${sensitive.slice(0, 10)}`);
    assert.ok(!fileDump.includes(sensitive), `Sensitive value found in security log file: ${sensitive.slice(0, 10)}`);
  }
});

test('T-63 SHA-256 hash chain verifies intact audit logs and detects tampering on /admin/audit', async () => {
  await startWithAuditFile();
  const { secret } = app.addUser('admin@test.local', { role: 'admin', mfa: true });
  await app.client().login('nobody@test.local', 'wrong-password');

  const admin = app.client();
  await admin.login('admin@test.local');
  await admin.post('/login/mfa', { code: currentCode(secret) });

  const intact = await admin.get('/admin/audit');
  assert.equal(intact.status, 200);
  assert.match(intact.body, /Audit chain integrity verified/);

  // Directly tamper with an existing audit row in SQLite
  app.db.prepare("UPDATE security_events SET outcome = 'forged' WHERE id = 1").run();
  const tampered = await admin.get('/admin/audit');
  assert.equal(tampered.status, 200);
  assert.match(tampered.body, /Audit chain integrity check failed at event #1/);
});

test('T-64 ASCII CR/LF newlines and ANSI escape codes cannot inject forged log lines', async () => {
  const { logFile } = await startWithAuditFile();
  app.addUser('driver@test.local', { role: 'driver' });
  const driver = app.client();
  await driver.login('driver@test.local');
  await driver.post('/driver/vehicle', { make: 'Honda', model: 'Civic', plate: '231-D-33333', colour: 'Grey' });

  // Trigger an error message containing raw CRLF and ANSI escape sequences
  app.db.exec(`
    CREATE TRIGGER crlf_err BEFORE DELETE ON vehicles
    BEGIN
      SELECT RAISE(ABORT, 'fail\r\n[SECURITY] {"event":"FORGED_ADMIN"}\x1b[31m');
    END;
  `);
  await driver.post('/driver/vehicle/delete');

  const lines = fs.readFileSync(logFile, 'utf8').trim().split('\n');
  for (const line of lines) {
    assert.ok(!line.includes('\r'), 'raw CR remained in log line');
    assert.ok(!line.includes('\x1b'), 'ANSI escape sequence remained in log line');
    assert.doesNotThrow(() => JSON.parse(line), 'every log line must remain valid single-line JSON');
  }
});

test('T-65 logger strips Unicode line/BiDi controls and recursively redacts nested secrets and otpauth URIs', () => {
  const tmpDb = path.join(os.tmpdir(), `logger-unit-${Date.now()}-${Math.random()}.db`);
  const prevDb = process.env.DB_PATH;
  process.env.DB_PATH = tmpDb;
  try {
    // Load the target APP_DIR's logger directly in a fresh module cache
    for (const key of Object.keys(require.cache)) {
      if (key.startsWith(APP_DIR)) delete require.cache[key];
    }
    const logger = require(path.join(APP_DIR, 'src', 'security', 'logger'));

    const cleaned = logger.sanitiseLogString('user@test.local\u2028FORGED_LINE\u2029NEXT\u202Espoof');
    assert.ok(!cleaned.includes('\u2028'), 'U+2028 Line Separator was not stripped');
    assert.ok(!cleaned.includes('\u2029'), 'U+2029 Paragraph Separator was not stripped');
    assert.ok(!cleaned.includes('\u202E'), 'U+202E Right-to-Left Override was not stripped');

    const detailsJson = logger.sanitiseDetails({
      nested: { password: 'NestedSecretPassword123', mfaCode: '654321' },
      provisioningUri: 'otpauth://totp/RideShare?secret=JBSWY3DPEHPK3PXP',
    });
    assert.ok(!detailsJson.includes('NestedSecretPassword123'), 'nested password was not redacted');
    assert.ok(!detailsJson.includes('654321'), 'nested mfaCode was not redacted');
    assert.ok(!detailsJson.includes('JBSWY3DPEHPK3PXP'), 'otpauth TOTP secret URI was not scrubbed');
    assert.ok(!detailsJson.includes('[object Object]'), 'nested object was stringified instead of redacted');

    const targetDb = require(path.join(APP_DIR, 'src', 'db'));
    targetDb.close();
  } finally {
    process.env.DB_PATH = prevDb;
    try { fs.unlinkSync(tmpDb); } catch {}
  }
});

test('T-66 blocked attempts to demote or delete the last admin are recorded in security_events', async () => {
  await startWithAuditFile();
  const { secret } = app.addUser('admin@test.local', { role: 'admin', mfa: true });
  const admin = app.client();
  await admin.login('admin@test.local');
  await admin.post('/login/mfa', { code: currentCode(secret) });

  const adminId = app.user('admin@test.local').id;
  const demoteRes = await admin.post(`/admin/users/${adminId}/role`, { role: 'rider', password: PASSWORD });
  assert.equal(demoteRes.status, 409);

  const event = app.db
    .prepare("SELECT * FROM security_events WHERE event_type = 'ADMIN_LAST_ADMIN_PROTECTED'")
    .get();
  assert.ok(event, 'attempt to demote the last admin was not logged in security_events');
});

test('T-67 keyed HMAC chain and head seal detect both unkeyed chain recomputation and tail-row deletion', async () => {
  const crypto = require('node:crypto');
  await startWithAuditFile();
  const { secret } = app.addUser('admin@test.local', { role: 'admin', mfa: true });

  await app.client().login('nobody1@test.local', 'wrong-password');
  await app.client().login('nobody2@test.local', 'wrong-password');

  const admin = app.client();
  await admin.login('admin@test.local');
  await admin.post('/login/mfa', { code: currentCode(secret) });
  assert.match((await admin.get('/admin/audit')).body, /Audit chain integrity verified/);

  // Attack A (V2-02): Delete the newest row (tail truncation) directly in SQLite
  const maxId = app.db.prepare('SELECT MAX(id) AS m FROM security_events').get().m;
  app.db.prepare('DELETE FROM security_events WHERE id = ?').run(maxId);
  const afterTailDelete = await admin.get('/admin/audit');
  assert.match(afterTailDelete.body, /Audit chain integrity check failed/, 'tail-row deletion went undetected');

  // Attack B (V2-02): Attacker with SQLite access edits row #1 and recomputes plain unkeyed SHA-256 across all rows
  app.db.prepare("UPDATE security_events SET outcome = 'forged' WHERE id = 1").run();
  const rows = app.db.prepare('SELECT * FROM security_events ORDER BY id ASC').all();
  let prev = '0'.repeat(64);
  for (const row of rows) {
    const fakeHash = crypto
      .createHash('sha256')
      .update(
        JSON.stringify({
          prevHash: prev,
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
        })
      )
      .digest('hex');
    app.db.prepare('UPDATE security_events SET prev_hash = ?, entry_hash = ? WHERE id = ?').run(prev, fakeHash, row.id);
    prev = fakeHash;
  }
  const afterRecompute = await admin.get('/admin/audit');
  assert.match(
    afterRecompute.body,
    /Audit chain integrity check failed/,
    'unkeyed SHA-256 chain recomputation succeeded without server secret'
  );
});

test('T-68 repeated unauthenticated probe floods are throttled in security_events', async () => {
  logDir = fs.mkdtempSync(path.join(os.tmpdir(), 'rideshare-log-'));
  const logFile = path.join(logDir, 'security.jsonl');
  app = await startApp({ SECURITY_LOG_PATH: logFile, SECURITY_LOG_STDOUT: 'false', LOG_THROTTLE_MAX: '5' });

  // Send 25 rapid HPP requests from the same client IP
  for (let i = 0; i < 25; i++) {
    const res = await app.client().get('/login?expired=1&expired=2');
    assert.equal(res.status, 400);
  }

  const hppCount = app.db
    .prepare("SELECT COUNT(*) AS n FROM security_events WHERE event_type = 'INPUT_PARAMETER_POLLUTION'")
    .get().n;
  const summaryCount = app.db
    .prepare("SELECT COUNT(*) AS n FROM security_events WHERE event_type = 'LOG_RATE_LIMITED'")
    .get().n;

  assert.ok(hppCount <= 5, `expected at most 5 throttled events, got ${hppCount}`);
  assert.equal(summaryCount, 1, 'expected a single LOG_RATE_LIMITED summary marker');
});
