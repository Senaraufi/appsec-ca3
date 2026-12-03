// Regression checks for the v1 -> v2 merge: admin re-authentication (SEC-03) on top of the v2 lockout (SEC-01).
const { test, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const { startApp, currentCode, PASSWORD } = require('./helper');

let app, admin, targetId;
beforeEach(async () => {
  app = await startApp();
  const { email, secret } = app.addUser('admin@test.local', { role: 'admin', mfa: true });
  app.addUser('rider@test.local');
  targetId = app.user('rider@test.local').id;
  admin = app.client();
  await admin.login(email);
  await admin.post('/login/mfa', { code: currentCode(secret) });
});
afterEach(() => app.stop());

const changeRole = (client, password) => client.post(`/admin/users/${targetId}/role`, { role: 'driver', password });

test('M-01 a wrong admin password is refused without a server error', async () => {
  assert.equal((await changeRole(admin, 'wrong-password')).status, 403);
  assert.equal(app.user('rider@test.local').role, 'rider');
  assert.equal((await changeRole(admin, PASSWORD)).status, 302);
});

test('M-02 parallel admin password guesses cannot get past the lockout', async () => {
  await admin.csrfToken();
  const guesses = [...Array(15).fill('wrong-password'), PASSWORD];
  await Promise.all(guesses.map((guess) => changeRole(admin.clone(), guess)));
  assert.equal(app.user('rider@test.local').role, 'rider', 'a guess beyond the 5th was still evaluated');
  assert.equal(await admin.isLoggedIn(), false);
});
