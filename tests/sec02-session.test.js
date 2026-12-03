const { test, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('child_process');
const os = require('os');
const path = require('path');
const { startApp, currentCode, sleep, APP_DIR, PASSWORD } = require('./helper');

let app;
afterEach(async () => {
  if (app) await app.stop();
  app = null;
});

async function loggedIn(env) {
  app = await startApp(env);
  app.addUser('rider@test.local');
  const client = app.client();
  await client.login('rider@test.local');
  assert.equal(await client.isLoggedIn(), true);
  return client;
}

test('T-20 session cookie is HttpOnly and SameSite=Strict, and authenticated pages are not cached', async () => {
  const client = await loggedIn();
  assert.match(client.setCookie, /HttpOnly/);
  assert.match(client.setCookie, /SameSite=Strict/);
  assert.equal((await client.get('/account')).headers.get('cache-control'), 'no-store');
});

test('T-21 session ID changes at login, MFA and password change, and the old ID stops working', async () => {
  app = await startApp();
  const { email, secret } = app.addUser('mfa@test.local', { mfa: true });
  const client = app.client();
  await client.login(email);
  const pending = client.clone();
  await client.post('/login/mfa', { code: currentCode(secret) });
  assert.notEqual(client.cookie, pending.cookie);
  assert.equal(await pending.isLoggedIn(), false);

  const beforeChange = client.clone();
  await client.post('/account/password', { currentPassword: PASSWORD, newPassword: 'Walnut-Sextant-88' });
  assert.notEqual(client.cookie, beforeChange.cookie);
  assert.equal(await beforeChange.isLoggedIn(), false);
  assert.equal(await client.isLoggedIn(), true);
});

test('T-22 a copied cookie is rejected after logout', async () => {
  const client = await loggedIn();
  const stolen = client.clone();
  await client.post('/logout');
  assert.equal(await stolen.isLoggedIn(), false);
});

test('T-23 a request in flight during logout does not bring the session back', async () => {
  const client = await loggedIn();
  const stolen = client.clone();
  await client.csrfToken(); // fetch before cloning so token loading does not change the race timing
  const [slow, logout] = [client.clone(), client.clone()];
  // The wrong-password check takes tens of ms (Argon2), so logout completes while it is still running.
  const inFlight = slow.post('/account/password', { currentPassword: 'wrong', newPassword: 'Walnut-Sextant-88' });
  await sleep(8);
  await logout.post('/logout');
  await inFlight;
  assert.equal(await stolen.isLoggedIn(), false, 'the logged-out session was saved again and works');
});

test('T-24 idle sessions expire on the server, and activity keeps them alive', async () => {
  const client = await loggedIn({ SESSION_IDLE_MINUTES: '0.05' }); // 3 seconds
  for (let i = 0; i < 4; i++) {
    await sleep(1000);
    assert.equal((await client.get('/account')).status, 200, 'active session must survive past the idle limit');
  }
  await sleep(4500);
  assert.equal(await client.isLoggedIn(), false);
});

test('T-25 sessions hit the absolute limit even while active', async () => {
  const client = await loggedIn({ SESSION_ABSOLUTE_MINUTES: '0.05' }); // 3 seconds
  await sleep(1500);
  assert.equal((await client.get('/account')).status, 200);
  await sleep(2000);
  assert.equal((await client.get('/account')).location, '/login?expired=1');
});

test('T-26 password change and "log out of all devices" end other sessions', async () => {
  const client = await loggedIn();
  const other = app.client();
  await other.login('rider@test.local');
  await client.post('/account/password', { currentPassword: PASSWORD, newPassword: 'Walnut-Sextant-88' });
  assert.equal(await other.isLoggedIn(), false);

  await other.login('rider@test.local', 'Walnut-Sextant-88');
  assert.equal(await other.isLoggedIn(), true);
  await client.post('/logout/all');
  assert.equal(await other.isLoggedIn(), false);
});

test('T-27 an admin changing a role ends that user\'s sessions', async () => {
  const rider = await loggedIn();
  const { email, secret } = app.addUser('admin@test.local', { role: 'admin', mfa: true });
  const admin = app.client();
  await admin.login(email);
  await admin.post('/login/mfa', { code: currentCode(secret) });
  await admin.post(`/admin/users/${app.user('rider@test.local').id}/role`, { role: 'driver', password: PASSWORD });
  assert.equal(app.user('rider@test.local').role, 'driver');
  assert.equal(await rider.isLoggedIn(), false);
});

test('T-28 a cookie with a modified signature is rejected', async () => {
  const client = await loggedIn();
  const forged = client.clone();
  const i = forged.cookie.length - 10;
  forged.cookie = forged.cookie.slice(0, i) + (forged.cookie[i] === 'A' ? 'B' : 'A') + forged.cookie.slice(i + 1);
  assert.equal(await forged.isLoggedIn(), false);
});

test('T-29 the app refuses to start with a missing or placeholder session secret', () => {
  for (const secret of ['', 'change-me', 'short']) {
    const result = spawnSync(process.execPath, ['src/server.js'], {
      cwd: APP_DIR,
      env: { ...process.env, SESSION_SECRET: secret, PORT: '0', DB_PATH: path.join(os.tmpdir(), 'rideshare-unused.db') },
      timeout: 5000,
      encoding: 'utf8',
    });
    assert.equal(result.status, 1, `started with secret "${secret}"`);
    assert.match(result.stderr, /SESSION_SECRET must be set/);
  }
});
