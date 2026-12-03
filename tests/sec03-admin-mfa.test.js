// SEC-03 / SEC-01 v2 verification: found during the v2 review (not part of the v1 tests).
// An account with the admin role must not get admin rights until MFA is enrolled ("MFA mandatory for admins").
// Fails on v2 f40c17c (admin without MFA gets 200); passes once isAdmin in src/security/access.js checks mfa_enabled.
const { test, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const { startApp } = require('./helper-csrf');

let app;
afterEach(async () => {
  if (app) await app.stop();
  app = null;
});

function addRide(riderId) {
  return app.db
    .prepare("INSERT INTO rides (rider_id, pickup, dropoff, notes, fare, status) VALUES (?, 'Secret Pickup St', 'Dropoff Rd', 'private note', 10, 'requested')")
    .run(riderId).lastInsertRowid;
}

async function as(email) {
  const client = app.client();
  await client.login(email);
  assert.equal(await client.isLoggedIn(), true, `login failed for ${email}`);
  return client;
}

async function world() {
  app = await startApp();
  app.addUser('alice@test.local');
  return { alice: app.user('alice@test.local') };
}

test('T-39 an admin who has not completed MFA cannot use admin rights to view other users\' rides', async () => {
  const { alice } = await world();
  const rideId = addRide(alice.id);
  app.addUser('nomfa-admin@test.local', { role: 'admin', mfa: false });
  const admin = await as('nomfa-admin@test.local'); // password only, MFA never enrolled
  const res = await admin.get(`/rides/${rideId}`);
  assert.equal(res.status, 404, 'admin rights must require MFA (SEC-01: MFA mandatory for admins)');
  assert.doesNotMatch(res.body, /Secret Pickup St|private note/);
});
