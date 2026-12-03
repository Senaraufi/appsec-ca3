// SEC-04 CSRF: black-box tests against the running app (see helper.js).
// Requests are sent with Node fetch, not a browser: these tests show what the SERVER accepts.
// Browser behaviour (SameSite, which headers are sent) has to be checked manually.
const { test, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const { startApp } = require('./helper-csrf');

let app;
afterEach(async () => {
  if (app) await app.stop();
  app = null;
});

const rideCount = () => app.db.prepare('SELECT COUNT(*) AS n FROM rides').get().n;
const RIDE = { pickup: 'Forged St', dropoff: 'Nowhere' };

async function rider(email = 'rider@test.local') {
  if (!app) app = await startApp();
  app.addUser(email);
  const client = app.client();
  await client.login(email);
  assert.equal(await client.isLoggedIn(), true);
  return client;
}

test('T-40 every form carries a token, and a request without one is rejected without side effects', async () => {
  const client = await rider();
  for (const page of ['/rides/new', '/account', '/account/mfa', '/login']) {
    assert.match((await client.get(page)).body, /name="_csrf" value="[A-Za-z0-9_-]{43}"/, page);
  }

  const res = await client.post('/rides', RIDE, { csrf: false });
  assert.equal(res.status, 403);
  assert.equal(rideCount(), 0);

  // Positive: the same request with the token succeeds.
  assert.equal((await client.post('/rides', RIDE)).status, 302);
  assert.equal(rideCount(), 1);
});

test('T-41 a wrong token, another session\'s token, or a duplicated token field is rejected', async () => {
  const alice = await rider('alice@test.local');
  const bob = await rider('bob@test.local');
  const bobsToken = await bob.csrfToken();
  const alicesToken = await alice.csrfToken();
  assert.notEqual(bobsToken, alicesToken);

  assert.equal((await alice.post('/rides', { ...RIDE, _csrf: 'x'.repeat(43) })).status, 403);
  assert.equal((await alice.post('/rides', { ...RIDE, _csrf: bobsToken })).status, 403);
  const duplicated = new URLSearchParams([['_csrf', alicesToken], ['_csrf', alicesToken], ['pickup', 'a'], ['dropoff', 'b']]);
  assert.equal((await alice.request('POST', '/rides', duplicated)).status, 403);
  assert.equal(rideCount(), 0);

  // The token is also accepted in a header (for scripts), but only the right one.
  assert.equal((await alice.post('/rides', RIDE, { csrf: false, headers: { 'X-CSRF-Token': bobsToken } })).status, 403);
  assert.equal((await alice.post('/rides', RIDE, { csrf: false, headers: { 'X-CSRF-Token': alicesToken } })).status, 302);
  assert.equal(rideCount(), 1);
});

test('T-42 a request from another origin is rejected even with a valid token', async () => {
  const client = await rider();
  const own = new URL(client.base).origin;
  const port = new URL(client.base).port;

  const foreign = [
    { Origin: 'http://evil.example' },
    { Origin: `http://127.0.0.1:${Number(port) + 1}` }, // same host, other port: "same-site" for SameSite
    { Origin: 'null' }, // sandboxed iframes and some redirects
    { Referer: 'http://evil.example/attack.html' }, // Origin stripped, Referer still foreign
    { Referer: 'not a url' },
  ];
  for (const headers of foreign) {
    assert.equal((await client.post('/rides', RIDE, { headers })).status, 403, JSON.stringify(headers));
  }
  assert.equal(rideCount(), 0);

  // Positive: own Origin, own Referer, and (documented rule) no Origin/Referer at all, each with the token.
  assert.equal((await client.post('/rides', RIDE, { headers: { Origin: own } })).status, 302);
  assert.equal((await client.post('/rides', RIDE, { headers: { Referer: `${own}/rides/new` } })).status, 302);
  assert.equal((await client.post('/rides', RIDE)).status, 302);
  assert.equal(rideCount(), 3);
});

test('T-43 login and registration cannot be forged (login CSRF)', async () => {
  app = await startApp();
  app.addUser('attacker@test.local');

  // A victim's browser that never loaded the login page has no anonymous session and no token.
  const victim = app.client();
  const forged = await victim.post('/login', { email: 'attacker@test.local', password: 'Marble-Otter-4471' }, { csrf: false });
  assert.equal(forged.status, 403);
  assert.equal(await victim.isLoggedIn(), false);

  const crossSite = await app.client().post('/login', { email: 'attacker@test.local', password: 'Marble-Otter-4471' }, { headers: { Origin: 'http://evil.example' } });
  assert.equal(crossSite.status, 403);

  const register = await app.client().post('/register', { name: 'Forged', email: 'forged@test.local', password: 'Quartz-Heron-5812', role: 'rider' }, { csrf: false });
  assert.equal(register.status, 403);
  assert.equal(app.user('forged@test.local'), undefined);

  // Positive: a real visit to the login page, then submitting it, works.
  const real = app.client();
  assert.equal((await real.login('attacker@test.local')).status, 302);
  assert.equal(await real.isLoggedIn(), true);
});

test('T-44 the token is bound to the session: the pre-login token stops working after login, logout needs a token', async () => {
  app = await startApp();
  app.addUser('rider@test.local');
  const client = app.client();
  const anonymousToken = await client.csrfToken();
  assert.ok(anonymousToken);
  await client.request('POST', '/login', { _csrf: anonymousToken, email: 'rider@test.local', password: 'Marble-Otter-4471' });
  assert.equal(await client.isLoggedIn(), true);

  assert.equal((await client.post('/rides', { ...RIDE, _csrf: anonymousToken })).status, 403);
  const loggedInToken = await client.csrfToken();
  assert.notEqual(loggedInToken, anonymousToken);

  // Forged logout is refused; a real logout works.
  assert.equal((await client.post('/logout', {}, { csrf: false })).status, 403);
  assert.equal(await client.isLoggedIn(), true);
  assert.equal((await client.post('/logout')).status, 302);
  assert.equal(await client.isLoggedIn(), false);
});

test('T-45 pages cannot be framed and do not advertise the framework', async () => {
  const client = await rider();
  for (const page of ['/login', '/rides']) {
    const res = await client.get(page);
    assert.equal(res.headers.get('x-frame-options'), 'DENY', page);
    assert.match(res.headers.get('content-security-policy') || '', /frame-ancestors 'none'/, page);
    assert.equal(res.headers.get('x-powered-by'), null, page);
  }
});

test('T-46 one IP cannot create unlimited anonymous sessions', async () => {
  app = await startApp();
  const existing = app.client();
  assert.ok(await existing.csrfToken());
  let status;
  for (let i = 0; i < 51; i += 1) status = (await app.client().get('/login')).status;
  assert.equal(status, 429);
  // A visitor who already has a session is not affected.
  assert.equal((await existing.get('/login')).status, 200);
  const sessions = app.db.prepare('SELECT COUNT(*) AS n FROM sessions').get().n;
  assert.ok(sessions <= 50, `${sessions} anonymous sessions stored`);
});

test('T-47 a CSRF rejection is recorded in the security log without the token', async () => {
  const client = await rider();
  const token = await client.csrfToken();
  assert.equal((await client.post('/rides', { ...RIDE, _csrf: `${token.slice(0, -1)}x` })).status, 403);
  assert.equal((await client.post('/rides', RIDE, { headers: { Origin: 'http://evil.example' } })).status, 403);

  const events = app.db.prepare("SELECT * FROM security_events WHERE event_type = 'CSRF_REJECTED' ORDER BY id").all();
  assert.equal(events.length, 2);
  assert.deepEqual(events.map((e) => JSON.parse(e.details).reason), ['token-mismatch', 'origin-mismatch']);
  assert.equal(events[0].path, '/rides');
  assert.ok(events[0].actor_id, 'logged-in user is recorded');
  for (const e of events) assert.ok(!JSON.stringify(e).includes(token.slice(0, 20)), 'token value must not be logged');
  // Logged once as CSRF_REJECTED, not a second time by the generic 403 hook.
  assert.equal(app.db.prepare("SELECT COUNT(*) AS n FROM security_events WHERE event_type = 'AUTH_ACCESS_DENIED'").get().n, 0);
});
