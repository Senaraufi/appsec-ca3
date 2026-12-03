// Test harness for the SEC-03/SEC-04 tests (sec03-authorisation, sec04-csrf). Same as helper.js but with
// CSRF options for negative tests: post(url, form, { csrf: false, headers }) and request(..., extraHeaders).
// Black-box harness: starts the real app as a child process on a throwaway database and talks to it over HTTP.
// APP_DIR selects which checkout is tested, so identical tests can run against v1 and v2!!!
const { spawn } = require('child_process');
const fs = require('fs');
const net = require('net');
const os = require('os');
const path = require('path');
const Database = require('better-sqlite3');
const argon2 = require('argon2');
const { authenticator } = require('otplib');

const APP_DIR = path.resolve(process.env.APP_DIR || path.join(__dirname, '..'));
const SECRET = 'test-only-secret-'.repeat(4);
const PASSWORD = 'Marble-Otter-4471';

const freePort = () =>
  new Promise((resolve) => {
    const server = net.createServer().listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
  });

async function startApp(env = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rideshare-test-'));
  const dbPath = path.join(dir, 'test.db');
  const port = await freePort();
  const child = spawn(process.execPath, ['src/server.js'], {
    cwd: APP_DIR,
    env: { ...process.env, SESSION_SECRET: SECRET, COOKIE_SECURE: 'false', DB_PATH: dbPath, PORT: String(port), ...env },
  });
  let output = '';
  await new Promise((resolve, reject) => {
    const onData = (chunk) => {
      output += chunk;
      if (output.includes('running on')) resolve();
    };
    child.stdout.on('data', onData);
    child.stderr.on('data', onData);
    child.on('exit', (code) => reject(new Error(`app exited with code ${code}: ${output}`)));
  });

  const db = new Database(dbPath);
  const passwordHash = await argon2.hash(PASSWORD, { type: argon2.argon2id, memoryCost: 19456, timeCost: 2, parallelism: 1 });

  return {
    db,
    client: () => new Client(`http://127.0.0.1:${port}`),
    user(email) {
      return db.prepare('SELECT * FROM users WHERE email = ?').get(email);
    },
    addUser(email, { role = 'rider', mfa = false } = {}) {
      const secret = mfa ? authenticator.generateSecret() : null;
      db.prepare('INSERT INTO users (name, email, password, role, mfa_secret, mfa_enabled) VALUES (?, ?, ?, ?, ?, ?)').run(
        'Test User', email, passwordHash, role, secret, mfa ? 1 : 0
      );
      return { email, secret };
    },
    async stop() {
      db.close();
      child.removeAllListeners('exit');
      await new Promise((resolve) => child.once('exit', resolve).kill());
      fs.rmSync(dir, { recursive: true, force: true });
    },
  };
}

// Minimal browser: keeps the session cookie and never follows redirects.
class Client {
  constructor(base) {
    this.base = base;
    this.cookie = null;
    this.setCookie = null;
  }

  async request(method, url, form, extraHeaders = {}) {
    const res = await fetch(this.base + url, {
      method,
      redirect: 'manual',
      headers: { ...(this.cookie ? { cookie: this.cookie } : {}), ...extraHeaders },
      body: form ? new URLSearchParams(form) : undefined,
    });
    const body = await res.text();
    const setCookie = res.headers.getSetCookie().find((c) => c.startsWith('rideshare.sid='));
    if (setCookie) {
      this.setCookie = setCookie;
      this.cookie = setCookie.split(';')[0];
    }
    return { status: res.status, location: res.headers.get('location'), headers: res.headers, body };
  }

  get(url) {
    return this.request('GET', url);
  }

  // SEC-04: reads the CSRF token for this session from a page with a form (login works logged in or not).
  // Returns undefined on versions without CSRF protection, so the same tests still run against them.
  async csrfToken() {
    const page = await this.get('/login');
    const match = page.body.match(/name="_csrf" value="([^"]+)"/);
    return match ? match[1] : undefined;
  }

  // Sends the session's CSRF token like a browser form would. Negative tests pass { csrf: false }
  // or their own _csrf value, and can add headers such as Origin.
  async post(url, form = {}, { csrf = true, headers = {} } = {}) {
    const token = csrf ? await this.csrfToken() : undefined;
    return this.request('POST', url, token ? { _csrf: token, ...form } : form, headers);
  }

  login(email, password = PASSWORD) {
    return this.post('/login', { email, password });
  }

  // A second client replaying the current cookie, i.e. a stolen session.
  clone() {
    const copy = new Client(this.base);
    copy.cookie = this.cookie;
    return copy;
  }

  async isLoggedIn() {
    return (await this.clone().get('/account')).status === 200;
  }
}

// A 6-digit code that is guaranteed wrong for every time step the server could accept.
function wrongCode(secret) {
  const now = Date.now();
  const valid = [-2, -1, 0, 1, 2].map((step) => authenticator.clone({ epoch: now + step * 30000 }).generate(secret));
  return ['000000', '111111', '222222', '333333', '444444', '555555'].find((code) => !valid.includes(code));
}

const currentCode = (secret) => authenticator.generate(secret);
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

module.exports = { startApp, wrongCode, currentCode, sleep, APP_DIR, PASSWORD };
