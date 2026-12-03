const { test, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const { startApp, wrongCode, currentCode, PASSWORD } = require('./helper');

// A fresh app per test keeps the in-memory per-IP rate limiters from leaking between tests.
let app;
beforeEach(async () => { app = await startApp(); });
afterEach(() => app.stop());

const register = (password, email = 'new.person@test.local') =>
  app.client().post('/register', { name: 'Jo Bloggs', email, password, role: 'rider' });

test('T-01 passwords are stored as salted Argon2id hashes', async () => {
  assert.equal((await register(PASSWORD, 'a@test.local')).status, 302);
  assert.equal((await register(PASSWORD, 'b@test.local')).status, 302);
  const [a, b] = [app.user('a@test.local').password, app.user('b@test.local').password];
  assert.match(a, /^\$argon2id\$v=19\$m=19456,t=2,p=1\$/);
  assert.notEqual(a, b, 'same password must give different hashes (unique salt)');
});

test('T-02 password policy rejects short, listed-common and personal passwords', async () => {
  for (const bad of ['Short-1', 'password1234', 'Bloggs-Copper-99', 'x'.repeat(129)]) {
    assert.equal((await register(bad)).status, 400, `accepted: ${bad.slice(0, 20)}`);
  }
  assert.equal(app.user('new.person@test.local'), undefined);
});

test('T-03 password policy rejects trivial variants of common passwords', async () => {
  const accepted = [];
  for (const [i, bad] of ['Password1234!', 'P@ssword12345', 'iloveyou12345', 'Qwerty1234567', 'bbbbbbbbbbbb', 'RideShare2027!'].entries()) {
    if ((await register(bad, `v${i}@test.local`)).status !== 400) accepted.push(bad);
  }
  assert.deepEqual(accepted, []);
});

test('T-04 login gives the same response for unknown email, wrong password and locked account', async () => {
  app.addUser('known@test.local');
  app.addUser('locked@test.local');
  app.db.prepare('UPDATE users SET locked_until = ? WHERE email = ?').run(Date.now() + 60000, 'locked@test.local');

  const unknown = await app.client().login('nobody@test.local', 'wrong-password');
  const wrong = await app.client().login('known@test.local', 'wrong-password');
  const locked = await app.client().login('locked@test.local');
  assert.equal(unknown.status, 401);
  assert.deepEqual([wrong.status, wrong.body], [unknown.status, unknown.body]);
  assert.deepEqual([locked.status, locked.body], [unknown.status, unknown.body]);

  const good = await app.client().login('known@test.local');
  assert.deepEqual([good.status, good.location], [302, '/']);
});

test('T-05 account locks after 5 wrong passwords sent one at a time', async () => {
  app.addUser('rider@test.local');
  for (let i = 0; i < 4; i++) await app.client().login('rider@test.local', 'wrong-password');
  assert.equal((await app.client().login('rider@test.local')).status, 302, '4 failures must not lock');
  for (let i = 0; i < 5; i++) await app.client().login('rider@test.local', 'wrong-password');
  assert.equal((await app.client().login('rider@test.local')).status, 401, 'correct password must be refused while locked');
});

test('T-06 account lockout also holds when guesses are sent in parallel', async () => {
  app.addUser('rider@test.local');
  const guesses = [...Array(15).fill('wrong-password'), PASSWORD];
  const results = await Promise.all(guesses.map((guess) => app.client().login('rider@test.local', guess)));
  assert.equal(results.filter((r) => r.status === 302).length, 0, 'a guess beyond the 5th was still evaluated and succeeded');
});

test('T-07 admins cannot use admin functions until MFA is enrolled', async () => {
  app.addUser('admin@test.local', { role: 'admin' });
  const admin = app.client();
  await admin.login('admin@test.local');
  assert.equal((await admin.get('/admin')).location, '/account/mfa?required=1');
  const target = app.addUser('victim@test.local');
  await admin.post(`/admin/users/${app.user(target.email).id}/delete`, { password: PASSWORD });
  assert.ok(app.user(target.email), 'state-changing admin route must also be blocked');
});

test('T-08 MFA login needs a correct code, and password alone gives no access', async () => {
  const { email, secret } = app.addUser('mfa@test.local', { mfa: true });
  const client = app.client();
  assert.equal((await client.login(email)).location, '/login/mfa');
  assert.equal(await client.isLoggedIn(), false);
  assert.equal((await client.post('/login/mfa', { code: wrongCode(secret) })).status, 401);
  assert.equal(await client.isLoggedIn(), false);
  assert.equal((await client.post('/login/mfa', { code: currentCode(secret) })).location, '/');
  assert.equal(await client.isLoggedIn(), true);
});

test('T-09 MFA guess limit cannot be reset by entering the password again', async () => {
  const { email, secret } = app.addUser('mfa@test.local', { mfa: true });
  // Attacker knows the password: guess 4 codes, log in again, guess 4 more.
  for (let round = 0; round < 2; round++) {
    const attacker = app.client();
    await attacker.login(email);
    for (let i = 0; i < 4; i++) await attacker.post('/login/mfa', { code: wrongCode(secret) });
  }
  const attacker = app.client();
  await attacker.login(email);
  await attacker.post('/login/mfa', { code: currentCode(secret) });
  assert.equal(await attacker.isLoggedIn(), false, 'logged in after 8 wrong codes; account never locked');
});

test('T-10 a TOTP code works only once', async () => {
  const { email, secret } = app.addUser('mfa@test.local', { mfa: true });
  const code = currentCode(secret);
  const victim = app.client();
  await victim.login(email);
  await victim.post('/login/mfa', { code });
  assert.equal(await victim.isLoggedIn(), true);

  const attacker = app.client();
  await attacker.login(email);
  await attacker.post('/login/mfa', { code });
  assert.equal(await attacker.isLoggedIn(), false, 'the same code was accepted a second time');
});

test('T-11 current password cannot be brute forced from a hijacked session', async () => {
  app.addUser('rider@test.local');
  const client = app.client();
  await client.login('rider@test.local');
  const before = app.user('rider@test.local').password;
  for (let i = 0; i < 10; i++) {
    await client.post('/account/password', { currentPassword: `wrong-${i}`, newPassword: 'Attacker-Chosen-1' });
  }
  await client.post('/account/password', { currentPassword: PASSWORD, newPassword: 'Attacker-Chosen-1' });
  assert.equal(app.user('rider@test.local').password, before, 'password changed after 10 wrong guesses');
});

test('T-12 password change works for the owner', async () => {
  app.addUser('rider@test.local');
  const client = app.client();
  await client.login('rider@test.local');
  const res = await client.post('/account/password', { currentPassword: PASSWORD, newPassword: 'Walnut-Sextant-88' });
  assert.equal(res.status, 200);
  assert.equal((await app.client().login('rider@test.local')).status, 401);
  assert.equal((await app.client().login('rider@test.local', 'Walnut-Sextant-88')).status, 302);
});

test('T-13 enabling MFA requires the account password', async () => {
  app.addUser('rider@test.local');
  const client = app.client();
  await client.login('rider@test.local');
  const secretFrom = (page) => page.body.match(/class="secret">([A-Z2-7]+)</)[1];

  const secret = secretFrom(await client.get('/account/mfa'));
  await client.post('/account/mfa/enable', { code: currentCode(secret) });
  assert.equal(app.user('rider@test.local').mfa_enabled, 0, 'a hijacked session could enrol its own authenticator');

  await client.post('/account/mfa/enable', { code: currentCode(secret), password: PASSWORD });
  assert.equal(app.user('rider@test.local').mfa_enabled, 1, 'the owner must still be able to enrol');
});

test('T-14 login is rate limited per IP across different accounts', async () => {
  const statuses = [];
  for (let i = 0; i < 21; i++) statuses.push((await app.client().login(`user${i}@test.local`, 'wrong-password')).status);
  assert.deepEqual([statuses[19], statuses[20]], [401, 429]);
});
