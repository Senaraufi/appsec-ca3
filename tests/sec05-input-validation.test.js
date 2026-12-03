const { test, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const { startApp, currentCode, PASSWORD } = require('./helper');

let app;
beforeEach(async () => {
  app = await startApp();
});
afterEach(() => app.stop());

async function loggedInAs(email, role = 'rider', mfa = false) {
  const created = app.addUser(email, { role, mfa });
  const client = app.client();
  await client.login(email);
  if (mfa) await client.post('/login/mfa', { code: currentCode(created.secret) });
  return { client, secret: created.secret, user: app.user(email) };
}

async function rawRequest(client, method, url, { body, contentType = 'application/x-www-form-urlencoded' } = {}) {
  const headers = {};
  if (client.cookie) headers.cookie = client.cookie;
  if (body !== undefined && contentType) headers['content-type'] = contentType;
  const res = await fetch(client.base + url, { method, redirect: 'manual', headers, body });
  return { status: res.status, location: res.headers.get('location'), headers: res.headers, body: await res.text() };
}

test('T-50 ride creation and editing enforce required presence, length bounds and valid text', async () => {
  const { client } = await loggedInAs('rider@test.local', 'rider');

  // Positive case: valid addresses with apostrophes/accents and multiline notes
  const ok = await client.post('/rides', {
    pickup: "O'Connell Street, Dublin 1",
    dropoff: 'Dún Laoghaire Harbour',
    notes: 'Two suitcases\nCall on arrival',
  });
  assert.equal(ok.status, 302);
  assert.match(ok.location, /^\/rides\/\d+$/);

  // Negative cases: missing, too short (1 char), punctuation-only, >120 pickup/dropoff, >500 notes, NUL bytes
  const badPayloads = [
    { pickup: '', dropoff: 'Cork' },
    { pickup: 'A', dropoff: 'Cork' },
    { pickup: '---', dropoff: 'Cork' },
    { pickup: 'X'.repeat(121), dropoff: 'Cork' },
    { pickup: 'Dublin', dropoff: 'Y'.repeat(121) },
    { pickup: 'Dublin', dropoff: 'Cork', notes: 'N'.repeat(501) },
    { pickup: 'Dublin\x00Airport', dropoff: 'Cork' },
  ];
  for (const payload of badPayloads) {
    const res = await client.post('/rides', payload);
    assert.equal(res.status, 400, `Expected 400 for payload: ${JSON.stringify(payload).slice(0, 50)}`);
    const editRes = await client.post(ok.location, payload);
    assert.equal(editRes.status, 400, `Edit must also reject: ${JSON.stringify(payload).slice(0, 50)}`);
  }
});

test('T-51 driver vehicle validation enforces make, model, plate and colour formats', async () => {
  const { client } = await loggedInAs('driver@test.local', 'driver');

  for (const bad of [
    { make: '', model: 'Corolla', plate: '241-D-12345', colour: 'Silver' },
    { make: 'T', model: 'Corolla', plate: '241-D-12345', colour: 'Silver' },
    { make: 'Toyota', model: 'Corolla', plate: '<script>', colour: 'Silver' },
    { make: 'Toyota', model: 'Corolla', plate: "' OR 1=1--", colour: 'Silver' },
    { make: 'Toyota', model: 'Corolla', plate: '241-D-1234567890', colour: 'Silver' },
    { make: 'Toyota', model: 'Corolla', plate: '241-D-12345', colour: '12345' },
  ]) {
    assert.equal((await client.post('/driver/vehicle', bad)).status, 400, `Accepted bad vehicle: ${JSON.stringify(bad)}`);
  }

  // Positive case: lowercase plate is normalised to uppercase
  const ok = await client.post('/driver/vehicle', {
    make: 'Toyota',
    model: 'Corolla',
    plate: '241-d-54321',
    colour: 'Dark Blue',
  });
  assert.equal(ok.status, 302);
  const saved = app.db.prepare('SELECT * FROM vehicles WHERE driver_id = ?').get(app.user('driver@test.local').id);
  assert.equal(saved.plate, '241-D-54321');
});

test('T-52 registration validates name, RFC-bounded email and blocks admin self-assignment', async () => {
  const client = app.client();
  for (const bad of [
    { name: '1', email: 'valid@test.local', password: PASSWORD, role: 'rider' },
    { name: '12345', email: 'valid@test.local', password: PASSWORD, role: 'rider' },
    { name: 'A'.repeat(81), email: 'valid@test.local', password: PASSWORD, role: 'rider' },
    { name: 'Ada Lovelace', email: 'bad..email@test..local', password: PASSWORD, role: 'rider' },
    { name: 'Ada Lovelace', email: `${'a'.repeat(250)}@test.local`, password: PASSWORD, role: 'rider' },
    { name: 'Ada Lovelace', email: 'escalate@test.local', password: PASSWORD, role: 'admin' },
  ]) {
    assert.equal((await client.post('/register', bad)).status, 400, `Accepted invalid registration: ${bad.email}`);
  }
  assert.equal(app.user('escalate@test.local'), undefined);
});

test('T-53 route :id parameters reject non-integer, zero, negative and out-of-range values with 400', async () => {
  const { client: rider } = await loggedInAs('rider@test.local', 'rider');
  const { client: driver } = await loggedInAs('driver@test.local', 'driver');
  const { client: admin } = await loggedInAs('admin@test.local', 'admin', true);

  for (const badId of ['abc', '0', '-5', '1.5', '1e3', '99999999999999999999']) {
    assert.equal((await rider.get(`/rides/${badId}`)).status, 400, `GET /rides/${badId}`);
    assert.equal((await rider.get(`/rides/${badId}/edit`)).status, 400, `GET /rides/${badId}/edit`);
    assert.equal((await driver.post(`/driver/rides/${badId}/accept`)).status, 400, `POST accept ${badId}`);
    assert.equal(
      (await admin.post(`/admin/users/${badId}/delete`, { password: PASSWORD })).status,
      400,
      `POST admin delete user ${badId}`
    );
    assert.equal((await admin.post(`/admin/rides/${badId}/delete`)).status, 400, `POST admin delete ride ${badId}`);
  }
});

test('T-54 HTTP parameter pollution and unexpected extra body fields are rejected with 400', async () => {
  const { client: rider } = await loggedInAs('rider@test.local', 'rider');

  // Duplicated query parameter (HPP array in req.query)
  assert.equal((await app.client().get('/login?expired=1&expired=2')).status, 400);

  // Duplicated body parameter (HPP array in req.body), including valid _csrf when SEC-04 is active
  const token = await rider.csrfToken();
  const csrfPrefix = token ? `_csrf=${encodeURIComponent(token)}&` : '';
  const hppBody = await rawRequest(rider, 'POST', '/rides', {
    body: `${csrfPrefix}pickup=Dublin&pickup=Cork&dropoff=Galway`,
  });
  assert.equal(hppBody.status, 400);

  // Mass-assignment / unexpected extra body parameters
  assert.equal((await rider.post('/rides', { pickup: 'Dublin', dropoff: 'Cork', fare: '0.01' })).status, 400);
  assert.equal((await rider.post('/rides', { pickup: 'Dublin', dropoff: 'Cork', status: 'completed' })).status, 400);
  assert.equal(
    (await app.client().post('/login', { email: 'rider@test.local', password: PASSWORD, isAdmin: 'true' })).status,
    400
  );
});

test('T-55 oversized URL-encoded bodies (>16kb) and >20 parameters are rejected with 413', async () => {
  const { client: rider } = await loggedInAs('rider@test.local', 'rider');

  const huge = await rawRequest(rider, 'POST', '/rides', {
    body: `pickup=Dublin&dropoff=Cork&notes=${'A'.repeat(20000)}`,
  });
  assert.equal(huge.status, 413);
  assert.ok(!huge.body.includes('PayloadTooLargeError'), 'must not leak error stack');

  const tooManyParams = Array.from({ length: 25 }, (_, i) => `field${i}=1`).join('&');
  const many = await rawRequest(rider, 'POST', '/rides', { body: tooManyParams });
  assert.equal(many.status, 413);
});

test('T-56 single-line validators reject invisible zero-width padding and Unicode line separators', async () => {
  const { client: rider } = await loggedInAs('rider@test.local', 'rider');

  // "A\u200B" has JS length 2 because of an invisible Zero-Width Space, bypassing naive .trim().length >= 2
  const zeroWidth = await rider.post('/rides', {
    pickup: 'A\u200B',
    dropoff: 'Heuston Station',
  });
  assert.equal(zeroWidth.status, 400, 'invisible U+200B padding bypassed minimum length check');

  // U+2028 (Line Separator) and U+2029 (Paragraph Separator) bypass ASCII-only control char regexes
  const unicodeLineSep = await rider.post('/rides', {
    pickup: 'Dublin\u2028Airport',
    dropoff: 'Heuston\u2029Station',
  });
  assert.equal(unicodeLineSep.status, 400, 'Unicode U+2028/U+2029 line breaks accepted in single-line field');

  // Right-to-Left Override (U+202E) spoofing in registration name
  const bidiName = await app.client().post('/register', {
    name: 'Admin\u202Euser',
    email: 'bidi@test.local',
    password: PASSWORD,
    role: 'rider',
  });
  assert.equal(bidiName.status, 400, 'Unicode BiDi override U+202E accepted in user name');
});

test('T-57 SQL injection payloads stay inert and stored XSS payloads are HTML-escaped with nosniff', async () => {
  const { client: rider } = await loggedInAs('rider@test.local', 'rider');

  // SQLi attempt on login does not bypass authentication
  const sqliLogin = await app.client().login("' OR '1'='1' --", "' OR '1'='1' --");
  assert.equal(sqliLogin.status, 401);

  // SQLi + XSS payloads in ride fields
  const create = await rider.post('/rides', {
    pickup: "O'Connell St'; DROP TABLE rides; --",
    dropoff: 'Heuston Station',
    notes: `<script>alert('xss')</script><img src=x onerror=alert(1)>`,
  });
  assert.equal(create.status, 302);

  // Rides table still exists and holds the literal string
  const count = app.db.prepare('SELECT COUNT(*) AS n FROM rides').get().n;
  assert.equal(count, 1);

  const page = await rider.get(create.location);
  assert.equal(page.status, 200);
  assert.equal(page.headers.get('x-content-type-options'), 'nosniff');
  assert.ok(!page.body.includes("<script>alert('xss')</script>"), 'unescaped <script> tag in HTML output');
  assert.ok(page.body.includes('&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;'));
});
