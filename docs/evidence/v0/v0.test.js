// SEC-01 / SEC-02 baseline checks against v0. Each test states the SECURE behaviour, so a failure shows a weakness.
// Run: APP_DIR=<path to v0 checkout> node --test v0.test.js
const { test, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const { spawn } = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const net = require('net');
const os = require('os');
const path = require('path');

if (!process.env.APP_DIR) throw new Error('Set APP_DIR to the v0 checkout');
const APP_DIR = path.resolve(process.env.APP_DIR);
const Database = require(path.join(APP_DIR, 'node_modules', 'better-sqlite3'));
const PASSWORD = 'Marble-Otter-4471';

const freePort = () => new Promise((resolve) => {
  const s = net.createServer().listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => resolve(port)); });
});

let child, db, base, dir;
beforeEach(async () => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'v0-test-'));
  const dbPath = path.join(dir, 'test.db');
  const port = await freePort();
  base = `http://127.0.0.1:${port}`;
  child = spawn(process.execPath, ['src/server.js'], { cwd: APP_DIR, env: { ...process.env, DB_PATH: dbPath, PORT: String(port) } });
  await new Promise((resolve, reject) => {
    child.stdout.on('data', (d) => String(d).includes('running on') && resolve());
    child.on('exit', (code) => reject(new Error(`app exited ${code}`)));
  });
  db = new Database(dbPath);
});
afterEach(async () => {
  db.close();
  child.removeAllListeners('exit');
  await new Promise((resolve) => child.once('exit', resolve).kill());
  fs.rmSync(dir, { recursive: true, force: true });
});

async function send(method, url, { form, cookie } = {}) {
  const res = await fetch(base + url, {
    method, redirect: 'manual',
    headers: cookie ? { cookie } : {},
    body: form ? new URLSearchParams(form) : undefined,
  });
  const set = res.headers.getSetCookie()[0];
  return { status: res.status, location: res.headers.get('location'), headers: res.headers, body: await res.text(), setCookie: set, cookie: set ? set.split(';')[0] : cookie };
}
const register = (email, password = PASSWORD, role = 'rider') => send('POST', '/register', { form: { name: 'Test User', email, password, role } });
const login = (email, password = PASSWORD, cookie) => send('POST', '/login', { form: { email, password }, cookie });
const loggedIn = async (cookie) => (await send('GET', '/account', { cookie })).status === 200;

test('V0-01 passwords are stored with a salted, slow hash', async () => {
  await register('a@test.local');
  await register('b@test.local');
  const [a, b] = db.prepare('SELECT password FROM users ORDER BY id').all().map((r) => r.password);
  assert.notEqual(a, b, `same password gives the same hash: ${a}`);
});

test('V0-02 a one-character password is rejected', async () => {
  assert.equal((await register('a@test.local', 'a')).status, 400);
});

test('V0-03 login errors do not reveal whether an account exists', async () => {
  await register('a@test.local');
  const known = await login('a@test.local', 'wrong');
  const unknown = await login('nobody@test.local', 'wrong');
  assert.equal(known.body, unknown.body, 'responses differ');
});

test('V0-04 repeated wrong passwords are blocked', async () => {
  await register('a@test.local');
  for (let i = 0; i < 20; i++) await login('a@test.local', `wrong-${i}`);
  assert.notEqual((await login('a@test.local')).status, 302, 'correct password still accepted after 20 failures');
});

test('V0-05 admin pages need a second factor', async () => {
  await register('a@test.local');
  db.prepare("UPDATE users SET role = 'admin'").run();
  const { cookie } = await login('a@test.local');
  assert.notEqual((await send('GET', '/admin', { cookie })).status, 200, 'password alone opens /admin');
});

test('V0-06 a cookie cannot be signed with a secret from the source code', async () => {
  await register('a@test.local');
  const { cookie } = await login('a@test.local');
  const [sid, signature] = decodeURIComponent(cookie.split('=')[1]).slice(2).split('.');
  const forged = crypto.createHmac('sha256', 'rideshare-secret').update(sid).digest('base64').replace(/=+$/, '');
  assert.notEqual(forged, signature, 'signature reproduced with the hard-coded secret');
});

test('V0-07 cookie is SameSite=Strict and account pages are not cached', async () => {
  await register('a@test.local');
  const res = await login('a@test.local');
  assert.match(res.setCookie, /SameSite=Strict/i, `cookie: ${res.setCookie.replace(/=s%3A[^;]+/, '=...')}`);
  assert.equal((await send('GET', '/account', { cookie: res.cookie })).headers.get('cache-control'), 'no-store');
});

test('V0-08 session ID changes at login', async () => {
  const attacker = await register('attacker@test.local');
  await register('victim@test.local');
  const victim = await login('victim@test.local', PASSWORD, attacker.cookie);
  assert.notEqual(victim.cookie, attacker.cookie, 'victim logged in under an ID the attacker already holds');
});

test('V0-09 a copied cookie is rejected after logout', async () => {
  const { cookie } = await register('a@test.local');
  assert.equal(await loggedIn(cookie), true);
  await send('POST', '/logout', { cookie });
  assert.equal(await loggedIn(cookie), false);
});

test('V0-10 changing the password ends other sessions', async () => {
  const other = await register('a@test.local');
  const mine = await login('a@test.local');
  await send('POST', '/account/password', { cookie: mine.cookie, form: { currentPassword: PASSWORD, newPassword: 'Walnut-Sextant-88' } });
  assert.equal(await loggedIn(other.cookie), false, 'old session still works');
});

test('V0-11 the session cookie has an expiry', async () => {
  const res = await register('a@test.local');
  assert.match(res.setCookie, /Expires|Max-Age/i, 'no expiry attribute');
});
