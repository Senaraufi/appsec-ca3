const db = require('../db');

const MAX_FAILED_ATTEMPTS = 5;
const LOCK_DURATION_MS = 15 * 60 * 1000;

function isLocked(user) {
  return Boolean(user.locked_until && user.locked_until > Date.now());
}

function recordFailedAttempt(userId) {
  db.prepare(
    `UPDATE users SET
       failed_logins = failed_logins + 1,
       locked_until = CASE WHEN failed_logins + 1 >= ? THEN ? ELSE locked_until END
     WHERE id = ?`
  ).run(MAX_FAILED_ATTEMPTS, Date.now() + LOCK_DURATION_MS, userId);
  db.prepare('UPDATE users SET failed_logins = 0 WHERE id = ? AND failed_logins >= ?').run(userId, MAX_FAILED_ATTEMPTS);
}

function clearFailedAttempts(userId) {
  db.prepare('UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = ?').run(userId);
}

module.exports = { isLocked, recordFailedAttempt, clearFailedAttempts, MAX_FAILED_ATTEMPTS, LOCK_DURATION_MS };
