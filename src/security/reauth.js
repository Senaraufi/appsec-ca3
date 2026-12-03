// SEC-03: re-authentication for high-impact admin actions (role change, user deletion).
// Wrong passwords count towards the same account lockout as the login form, so a hijacked
// admin session cannot be used to guess the password. If the lock is reached, every session of
// that account is revoked and the current one is ended.
const db = require('../db');
const { verifyPassword } = require('../passwords');
const { isLocked, claimAttempt, clearFailedAttempts } = require('./lockout');
const { endSession, revokeAllSessions } = require('./session');

const findUserById = (id) => db.prepare('SELECT * FROM users WHERE id = ?').get(id);

// Resolves to 'ok', 'wrong' (render an error) or 'locked' (the session has already been ended).
async function reauthenticate(req, res, password) {
  const user = findUserById(req.user.id);
  // The attempt is counted before the password is checked, so parallel guesses cannot pass the lock check.
  if (claimAttempt(user.id) && typeof password === 'string' && password.length <= 1024 && (await verifyPassword(password, user.password))) {
    clearFailedAttempts(user.id);
    return 'ok';
  }
  if (isLocked(findUserById(user.id))) {
    revokeAllSessions(user.id);
    await new Promise((resolve) => endSession(req, res, resolve));
    res.redirect('/login?expired=1');
    return 'locked';
  }
  return 'wrong';
}

module.exports = { reauthenticate };
