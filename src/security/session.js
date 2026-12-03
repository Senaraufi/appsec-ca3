const session = require('express-session');
const SqliteStore = require('better-sqlite3-session-store')(session);
const db = require('../db');
const config = require('../config');

const COOKIE_NAME = 'rideshare.sid';
const cookieOptions = {
  httpOnly: true,
  sameSite: 'strict',
  secure: config.cookieSecure,
  path: '/',
};

const sessionMiddleware = session({
  name: COOKIE_NAME,
  secret: config.sessionSecret,
  store: new SqliteStore({ client: db, expired: { clear: true, intervalMs: 15 * 60 * 1000 } }),
  resave: false,
  saveUninitialized: false,
  rolling: true,
  cookie: { ...cookieOptions, maxAge: config.sessionIdleTimeoutMs },
});

function regenerate(req) {
  return new Promise((resolve, reject) => req.session.regenerate((err) => (err ? reject(err) : resolve())));
}

function save(req) {
  return new Promise((resolve, reject) => req.session.save((err) => (err ? reject(err) : resolve())));
}

// New session ID on every privilege change (login, MFA, password change) to prevent session fixation.
async function establishSession(req, user) {
  await regenerate(req);
  const now = Date.now();
  req.session.userId = user.id;
  req.session.sessionVersion = user.session_version;
  req.session.createdAt = now;
  req.session.lastActivity = now;
  await save(req);
}

function endSession(req, res, callback) {
  req.session.destroy(() => {
    res.clearCookie(COOKIE_NAME, cookieOptions);
    callback();
  });
}

function revokeAllSessions(userId) {
  db.prepare('UPDATE users SET session_version = session_version + 1 WHERE id = ?').run(userId);
}

// Runs on every request: enforces idle/absolute timeouts and server-side revocation,
// and loads the current user from the database instead of trusting session copies.
function loadSessionUser(req, res, next) {
  res.locals.currentUser = null;
  if (!req.session.userId) return next();

  const now = Date.now();
  const user = db
    .prepare('SELECT id, name, email, role, mfa_enabled, session_version FROM users WHERE id = ?')
    .get(req.session.userId);

  const expired =
    now - req.session.createdAt > config.sessionAbsoluteTimeoutMs ||
    now - req.session.lastActivity > config.sessionIdleTimeoutMs;
  const revoked = !user || user.session_version !== req.session.sessionVersion;

  if (expired || revoked) {
    return endSession(req, res, () => res.redirect('/login?expired=1'));
  }

  req.session.lastActivity = now;
  req.user = user;
  res.locals.currentUser = user;
  res.set('Cache-Control', 'no-store');
  next();
}

module.exports = { sessionMiddleware, loadSessionUser, establishSession, endSession, revokeAllSessions };
