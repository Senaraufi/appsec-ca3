// SEC-03: re-authentication for high-impact admin actions (role change, user deletion).
// Wrong passwords count towards the same account lockout as the login form, so a hijacked
// admin session cannot be used to guess the password. If the lock is reached, every session of
// that account is revoked and the current one is ended.
//
// MERGE NOTE (v1 -> v2): v2 replaced recordFailedAttempt with claimAttempt and added
// confirmPassword/rejectReauth in routes/auth.js. After merging, switch this file to
// claimAttempt (count the attempt before verifying) or the import below will be undefined.
const db = require('../db');
const { verifyPassword } = require('../passwords');
const { isLocked, recordFailedAttempt, clearFailedAttempts } = require('./lockout');
const { endSession, revokeAllSessions } = require('./session');

const findUserById = (id) => db.prepare('SELECT * FROM users WHERE id = ?').get(id);

// Resolves to 'ok', 'wrong' (render an error) or 'locked' (the session has already been ended).
async function reauthenticate(req, res, password) {
  const user = findUserById(req.user.id);
  if (!isLocked(user) && (await verifyPassword(String(password || ''), user.password))) {
    clearFailedAttempts(user.id);
    return 'ok';
  }
  if (!isLocked(user)) recordFailedAttempt(user.id);
  if (isLocked(findUserById(user.id))) {
    revokeAllSessions(user.id);
    await new Promise((resolve) => endSession(req, res, resolve));
    res.redirect('/login?expired=1');
    return 'locked';
  }
  return 'wrong';
}

module.exports = { reauthenticate };
