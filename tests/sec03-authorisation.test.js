// SEC-03 Authorisation: black-box tests against the running app (see helper.js).
// Each control has a positive test (authorised user succeeds) and negative tests (bypass attempts fail
// AND the database is unchanged).
const { test, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const { startApp, currentCode, PASSWORD } = require('./helper-csrf');

let app;
afterEach(async () => {
  if (app) await app.stop();
  app = null;
});

// Users with distinct names so data leaks are visible in response bodies.
function addNamed(email, name, opts) {
  app.addUser(email, opts);
  app.db.prepare('UPDATE users SET name = ? WHERE email = ?').run(name, email);
  return app.user(email);
}

function addRide(riderId, { driverId = null, status = 'requested', pickup = 'Secret Pickup St', notes = 'private note' } = {}) {
  return app.db
    .prepare('INSERT INTO rides (rider_id, driver_id, pickup, dropoff, notes, fare, status) VALUES (?, ?, ?, ?, ?, 10, ?)')
    .run(riderId, driverId, pickup, 'Dropoff Rd', notes, status).lastInsertRowid;
}

const ride = (id) => app.db.prepare('SELECT * FROM rides WHERE id = ?').get(id);

async function as(email) {
  const client = app.client();
  await client.login(email);
  assert.equal(await client.isLoggedIn(), true, `login failed for ${email}`);
  return client;
}

async function asAdmin(email) {
  const { secret } = app.addUser(email, { role: 'admin', mfa: true });
  const client = app.client();
  await client.login(email);
  await client.post('/login/mfa', { code: currentCode(secret) });
  assert.equal(await client.isLoggedIn(), true, `admin login failed for ${email}`);
  return { client, user: app.user(email) };
}

async function world() {
  app = await startApp();
  const alice = addNamed('alice@test.local', 'Alice Owner');
  const bob = addNamed('bob@test.local', 'Bob Other');
  const dave = addNamed('dave@test.local', 'Dave Driver', { role: 'driver' });
  const erin = addNamed('erin@test.local', 'Erin Driver', { role: 'driver' });
  app.db.prepare("INSERT INTO vehicles (driver_id, make, model, plate) VALUES (?, 'Ford', 'Focus', 'D-1'), (?, 'Kia', 'Ceed', 'D-2')").run(dave.id, erin.id);
  return { alice, bob, dave, erin };
}

test('T-30 a rider can view their own ride but not another rider\'s (IDOR)', async () => {
  const { alice } = await world();
  const rideId = addRide(alice.id);

  const owner = await (await as('alice@test.local')).get(`/rides/${rideId}`);
  assert.equal(owner.status, 200);
  assert.match(owner.body, /Secret Pickup St/);

  const other = await (await as('bob@test.local')).get(`/rides/${rideId}`);
  assert.equal(other.status, 404);
  assert.doesNotMatch(other.body, /Secret Pickup St|private note|Alice/);

  // A missing ID and a forbidden ID must look the same, so IDs cannot be enumerated.
  const missing = await (await as('bob@test.local')).get('/rides/99999');
  assert.equal(missing.status, other.status);
});

test('T-31 drivers see open requests (first name only) and their own rides, not other drivers\' rides', async () => {
  const { alice, dave } = await world();
  const open = addRide(alice.id);
  const davesRide = addRide(alice.id, { driverId: dave.id, status: 'completed', pickup: 'Daves Job Rd' });

  const dave1 = await as('dave@test.local');
  const openView = await dave1.get(`/rides/${open}`);
  assert.equal(openView.status, 200);
  assert.match(openView.body, /Alice/);
  assert.doesNotMatch(openView.body, /Alice Owner/, 'unassigned driver should not see the full name');
  assert.match((await dave1.get('/driver')).body, /Alice/);
  assert.doesNotMatch((await dave1.get('/driver')).body, /Alice Owner<\/td><td>Secret/);

  const assigned = await dave1.get(`/rides/${davesRide}`);
  assert.equal(assigned.status, 200);
  assert.match(assigned.body, /Alice Owner/);

  const erin = await as('erin@test.local');
  const foreign = await erin.get(`/rides/${davesRide}`);
  assert.equal(foreign.status, 404);
  assert.doesNotMatch(foreign.body, /Daves Job Rd/);
});

test('T-32 an admin can view any ride', async () => {
  const { alice } = await world();
  const rideId = addRide(alice.id);
  const { client } = await asAdmin('admin@test.local');
  const res = await client.get(`/rides/${rideId}`);
  assert.equal(res.status, 200);
  assert.match(res.body, /Alice Owner/);
});

test('T-33 a rider cannot edit, cancel or delete another rider\'s ride', async () => {
  const { alice } = await world();
  const rideId = addRide(alice.id);
  const before = ride(rideId);
  const bob = await as('bob@test.local');

  assert.equal((await bob.get(`/rides/${rideId}/edit`)).status, 404);
  assert.equal((await bob.post(`/rides/${rideId}`, { pickup: 'Hacked', dropoff: 'Hacked' })).status, 404);
  assert.equal((await bob.post(`/rides/${rideId}/cancel`)).status, 404);
  assert.equal((await bob.post(`/rides/${rideId}/delete`)).status, 404);
  assert.deepEqual(ride(rideId), before);

  // Positive: the owner can.
  const alice1 = await as('alice@test.local');
  assert.equal((await alice1.post(`/rides/${rideId}`, { pickup: 'New St', dropoff: 'Dropoff Rd' })).status, 302);
  assert.equal(ride(rideId).pickup, 'New St');
  assert.equal((await alice1.post(`/rides/${rideId}/cancel`)).status, 302);
  assert.equal(ride(rideId).status, 'cancelled');
});

test('T-34 a driver cannot complete another driver\'s ride, and riders cannot use driver actions', async () => {
  const { alice, dave } = await world();
  const rideId = addRide(alice.id, { driverId: dave.id, status: 'accepted' });

  const erin = await as('erin@test.local');
  assert.equal((await erin.post(`/driver/rides/${rideId}/complete`)).status, 404);
  assert.equal(ride(rideId).status, 'accepted');

  const open = addRide(alice.id);
  const bob = await as('bob@test.local');
  assert.equal((await bob.post(`/driver/rides/${open}/accept`)).status, 403);
  assert.equal(ride(open).driver_id, null);

  const dave1 = await as('dave@test.local');
  assert.equal((await dave1.post(`/driver/rides/${rideId}/complete`)).status, 302);
  assert.equal(ride(rideId).status, 'completed');
});

test('T-35 role change and user deletion need the admin\'s password', async () => {
  const { bob } = await world();
  const { client } = await asAdmin('admin@test.local');

  assert.equal((await client.post(`/admin/users/${bob.id}/role`, { role: 'admin' })).status, 403);
  assert.equal((await client.post(`/admin/users/${bob.id}/role`, { role: 'admin', password: 'wrong-password-1' })).status, 403);
  assert.equal(app.user('bob@test.local').role, 'rider');
  assert.equal((await client.post(`/admin/users/${bob.id}/delete`, { password: 'wrong-password-1' })).status, 403);
  assert.ok(app.user('bob@test.local'));

  assert.equal((await client.post(`/admin/users/${bob.id}/role`, { role: 'driver', password: PASSWORD })).status, 302);
  assert.equal(app.user('bob@test.local').role, 'driver');
  assert.equal((await client.post(`/admin/users/${bob.id}/delete`, { password: PASSWORD })).status, 302);
  assert.equal(app.user('bob@test.local'), undefined);
});

test('T-36 the last admin cannot be demoted, even when two admins demote each other at once', async () => {
  await world();
  const a = await asAdmin('a@test.local');
  const b = await asAdmin('b@test.local');

  const [r1, r2] = await Promise.all([
    a.client.post(`/admin/users/${b.user.id}/role`, { role: 'rider', password: PASSWORD }),
    b.client.post(`/admin/users/${a.user.id}/role`, { role: 'rider', password: PASSWORD }),
  ]);
  const admins = app.db.prepare("SELECT COUNT(*) AS n FROM users WHERE role = 'admin'").get().n;
  assert.equal(admins, 1, `responses ${r1.status}/${r2.status}`);
  assert.deepEqual([r1.status, r2.status].sort(), [302, 409]);

  // The remaining admin cannot demote themselves either.
  const survivor = app.user('a@test.local').role === 'admin' ? a : b;
  assert.equal((await survivor.client.post(`/admin/users/${survivor.user.id}/role`, { role: 'rider', password: PASSWORD })).status, 409);
  assert.equal(app.user(survivor.user.email).role, 'admin');
});

test('T-37 guessing the admin password from a hijacked admin session locks the account and ends its sessions', async () => {
  const { bob } = await world();
  const { client, user } = await asAdmin('admin@test.local');
  const other = client.clone();

  let last;
  for (let i = 0; i < 5; i += 1) {
    last = await client.post(`/admin/users/${bob.id}/role`, { role: 'admin', password: `wrong-guess-${i}` });
  }
  assert.equal(last.status, 302);
  assert.match(last.location, /\/login/);
  assert.equal(await other.isLoggedIn(), false);
  assert.ok(app.user(user.email).locked_until > Date.now());
  assert.equal(app.user('bob@test.local').role, 'rider');
});

test('T-38 non-admins are refused on every admin action', async () => {
  const { alice, bob } = await world();
  const rideId = addRide(alice.id);
  const rider = await as('bob@test.local');

  assert.equal((await rider.get('/admin')).status, 403);
  assert.equal((await rider.post(`/admin/users/${bob.id}/role`, { role: 'admin', password: PASSWORD })).status, 403);
  assert.equal((await rider.post(`/admin/users/${alice.id}/delete`, { password: PASSWORD })).status, 403);
  assert.equal((await rider.post(`/admin/rides/${rideId}/delete`)).status, 403);
  assert.equal(app.user('bob@test.local').role, 'rider');
  assert.ok(ride(rideId));
});

test('T-39 an admin who has not completed MFA cannot use admin rights to view other users\' rides', async () => {
  const { alice } = await world();
  const rideId = addRide(alice.id);
  app.addUser('nomfa-admin@test.local', { role: 'admin', mfa: false });
  const admin = await as('nomfa-admin@test.local'); // password only, MFA never enrolled
  const res = await admin.get(`/rides/${rideId}`);
  assert.equal(res.status, 404, 'admin rights must require MFA (SEC-01: MFA mandatory for admins)');
  assert.doesNotMatch(res.body, /Secret Pickup St|private note/);
});
