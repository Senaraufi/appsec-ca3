const db = require('../db');

const MAX_FAILED_ATTEMPTS = 5;
const LOCK_DURATION_MS = 15 * 60 * 1000;

// Password and MFA guesses are counted separately, so a correct password cannot reset the MFA counter.
const FACTORS = {
  password: { counter: 'failed_logins', lock: 'locked_until' },
  mfa: { counter: 'failed_mfa', lock: 'mfa_locked_until' },
};

function isLocked(user, factor = 'password') {
  const until = user[FACTORS[factor].lock];
  return Boolean(until && until > Date.now());
}

// Counts the attempt BEFORE the credential is checked, in one UPDATE, so parallel guesses cannot all pass
// the lock check first. Returns false if the account is locked and the credential must not be evaluated.
function claimAttempt(userId, factor = 'password') {
  const { counter, lock } = FACTORS[factor];
  const now = Date.now();
  const result = db
    .prepare(
      `UPDATE users SET
         ${counter} = CASE WHEN ${counter} + 1 >= @max THEN 0 ELSE ${counter} + 1 END,
         ${lock} = CASE WHEN ${counter} + 1 >= @max THEN @until ELSE NULL END
       WHERE id = @userId AND (${lock} IS NULL OR ${lock} <= @now)`
    )
    .run({ userId, now, max: MAX_FAILED_ATTEMPTS, until: now + LOCK_DURATION_MS });
  return result.changes === 1;
}

function clearFailedAttempts(userId, factor = 'password') {
  const { counter, lock } = FACTORS[factor];
  db.prepare(`UPDATE users SET ${counter} = 0, ${lock} = NULL WHERE id = ?`).run(userId);
}

module.exports = { isLocked, claimAttempt, clearFailedAttempts, MAX_FAILED_ATTEMPTS, LOCK_DURATION_MS };
