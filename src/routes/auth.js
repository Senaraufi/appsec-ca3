const express = require('express');
const db = require('../db');
const asyncHandler = require('../middleware/async');
const { requireLogin } = require('../middleware/auth');
const { hashPassword, verifyPassword, needsRehash, simulatePasswordCheck } = require('../passwords');
const { validatePassword } = require('../security/password-policy');
const { isLocked, claimAttempt, clearFailedAttempts } = require('../security/lockout');
const { loginLimiter, mfaLimiter, registerLimiter } = require('../security/rate-limit');
const { establishSession, endSession, revokeAllSessions } = require('../security/session');
const mfa = require('../security/mfa');
const { logSecurityEvent } = require('../security/logger');
const {
  allowBodyFields,
  validateRegistrationInput,
  validateLoginInput,
  validateMfaCodeInput,
} = require('../security/validation');
const { anonymousSessionLimiter } = require('../security/csrf');

const router = express.Router();

const INVALID_LOGIN = 'Invalid email or password.';
const MFA_PENDING_TTL_MS = 5 * 60 * 1000;
const MAX_MFA_ATTEMPTS = 5;

const findUserByEmail = (email) => db.prepare('SELECT * FROM users WHERE lower(email) = ?').get(email);
const findUserById = (id) => db.prepare('SELECT * FROM users WHERE id = ?').get(id);

function logFailure(req, event, userId, details) {
  logSecurityEvent(req, { event, outcome: 'failure', targetType: 'user', targetId: userId, details });
}

function logLockout(req, userId, trigger) {
  logSecurityEvent(req, { event: 'AUTH_ACCOUNT_LOCKOUT', outcome: 'locked', targetType: 'user', targetId: userId, details: { trigger } });
}

// Re-authentication for a logged-in user. Shares the login lockout counter.
async function confirmPassword(user, password) {
  if (!claimAttempt(user.id)) return false;
  if (typeof password !== 'string' || password.length === 0 || password.length > 1024) return false;
  if (!(await verifyPassword(password, user.password))) return false;
  clearFailedAttempts(user.id);
  return true;
}

// If a logged-in session has just used up the guess limit, treat it as hijacked and sign the account out everywhere.
function rejectReauth(req, res, view, locals) {
  if (isLocked(findUserById(req.user.id))) {
    revokeAllSessions(req.user.id);
    logLockout(req, req.user.id, 'reauth_failures');
    return endSession(req, res, () => res.redirect('/login?expired=1'));
  }
  return res.status(400).render(view, locals);
}

router.get('/register', anonymousSessionLimiter, (req, res) => {
  res.render('register', { error: null });
});

router.post(
  '/register',
  registerLimiter,
  allowBodyFields(['name', 'email', 'password', 'role']),
  asyncHandler(async (req, res) => {
    const { value, error } = validateRegistrationInput(req.body);
    if (error) {
      return res.status(400).render('register', { error });
    }
    const { name, email, password, role } = value;
    const policyError = validatePassword(password, { email, name });
    if (policyError) return res.status(400).render('register', { error: policyError });
    if (findUserByEmail(email)) {
      logSecurityEvent(req, {
        event: 'USER_REGISTER_FAILURE',
        outcome: 'failure',
        details: { attemptedEmail: email, reason: 'duplicate_email' },
      });
      return res.status(400).render('register', { error: 'Registration failed. If you already have an account, log in instead.' });
    }
    const result = db
      .prepare('INSERT INTO users (name, email, password, role) VALUES (?, ?, ?, ?)')
      .run(name, email, await hashPassword(password), role);
    const createdUser = findUserById(result.lastInsertRowid);
    logSecurityEvent(req, {
      event: 'USER_REGISTERED',
      outcome: 'success',
      actor: createdUser,
      targetType: 'user',
      targetId: createdUser.id,
      details: { email, role },
    });
    await establishSession(req, createdUser);
    res.redirect('/');
  })
);

router.get('/login', anonymousSessionLimiter, (req, res) => {
  const notice = req.query.expired ? 'Your session has ended. Please log in again.' : null;
  res.render('login', { error: null, notice });
});

router.post(
  '/login',
  loginLimiter,
  allowBodyFields(['email', 'password']),
  asyncHandler(async (req, res) => {
    const { value, error } = validateLoginInput(req.body);
    if (error) {
      return res.status(400).render('login', { error, notice: null });
    }
    const { email, password } = value;
    const user = findUserByEmail(email);

    if (!user || !claimAttempt(user.id)) {
      await simulatePasswordCheck(password);
      logSecurityEvent(req, {
        event: 'AUTH_LOGIN_FAILURE',
        outcome: 'failure',
        targetType: user ? 'user' : null,
        targetId: user ? user.id : null,
        details: { attemptedEmail: email, reason: user ? 'account_locked' : 'unknown_user' },
      });
      return res.status(401).render('login', { error: INVALID_LOGIN, notice: null });
    }
    if (!(await verifyPassword(password, user.password))) {
      logFailure(req, 'AUTH_LOGIN_FAILURE', user.id, { attemptedEmail: email, reason: 'invalid_password' });
      if (isLocked(findUserById(user.id))) logLockout(req, user.id, 'password_failures');
      return res.status(401).render('login', { error: INVALID_LOGIN, notice: null });
    }

    clearFailedAttempts(user.id);
    if (needsRehash(user.password)) {
      db.prepare('UPDATE users SET password = ? WHERE id = ?').run(await hashPassword(password), user.id);
    }

    if (user.mfa_enabled) {
      await new Promise((resolve, reject) => req.session.regenerate((err) => (err ? reject(err) : resolve())));
      req.session.mfaPending = { userId: user.id, attempts: 0, expiresAt: Date.now() + MFA_PENDING_TTL_MS };
      return res.redirect('/login/mfa');
    }
    await establishSession(req, user);
    logSecurityEvent(req, {
      event: 'AUTH_LOGIN_SUCCESS',
      outcome: 'success',
      actor: user,
      targetType: 'user',
      targetId: user.id,
      details: { mfa: false },
    });
    res.redirect('/');
  })
);

function requirePendingMfa(req, res, next) {
  const pending = req.session.mfaPending;
  if (!pending || pending.expiresAt < Date.now()) {
    delete req.session.mfaPending;
    return res.redirect('/login?expired=1');
  }
  next();
}

router.get('/login/mfa', requirePendingMfa, (req, res) => {
  res.render('login-mfa', { error: null });
});

router.post(
  '/login/mfa',
  mfaLimiter,
  requirePendingMfa,
  allowBodyFields(['code']),
  asyncHandler(async (req, res) => {
    const { value: code, error } = validateMfaCodeInput(req.body.code);
    if (error) {
      return res.status(400).render('login-mfa', { error });
    }
    const pending = req.session.mfaPending;
    const user = findUserById(pending.userId);
    if (!user || !claimAttempt(user.id, 'mfa')) {
      logSecurityEvent(req, {
        event: 'AUTH_LOGIN_FAILURE',
        outcome: 'failure',
        targetType: user ? 'user' : null,
        targetId: user ? user.id : null,
        details: { reason: user ? 'account_locked_during_mfa' : 'missing_user' },
      });
      return endSession(req, res, () => res.redirect('/login?expired=1'));
    }
    if (!mfa.consumeCode(code, user)) {
      pending.attempts += 1;
      logFailure(req, 'AUTH_LOGIN_FAILURE', user.id, { reason: 'invalid_mfa_code', attempt: pending.attempts });
      if (isLocked(findUserById(user.id), 'mfa')) logLockout(req, user.id, 'mfa_failures');
      if (pending.attempts >= MAX_MFA_ATTEMPTS) {
        return endSession(req, res, () => res.redirect('/login?expired=1'));
      }
      return res.status(401).render('login-mfa', { error: 'Invalid authentication code.' });
    }
    clearFailedAttempts(user.id, 'mfa');
    await establishSession(req, user);
    logSecurityEvent(req, {
      event: 'AUTH_LOGIN_SUCCESS',
      outcome: 'success',
      actor: user,
      targetType: 'user',
      targetId: user.id,
      details: { mfa: true },
    });
    res.redirect('/');
  })
);

router.post('/logout', allowBodyFields([]), (req, res) => {
  if (req.user) {
    logSecurityEvent(req, {
      event: 'AUTH_LOGOUT',
      outcome: 'success',
      targetType: 'user',
      targetId: req.user.id,
    });
  }
  endSession(req, res, () => res.redirect('/login'));
});

router.post('/logout/all', requireLogin, allowBodyFields([]), (req, res) => {
  revokeAllSessions(req.user.id);
  logSecurityEvent(req, {
    event: 'SESSION_REVOKE_ALL',
    outcome: 'success',
    targetType: 'user',
    targetId: req.user.id,
  });
  endSession(req, res, () => res.redirect('/login'));
});

router.get('/account', requireLogin, (req, res) => {
  res.render('account', { error: null, success: null });
});

router.post(
  '/account/password',
  requireLogin,
  allowBodyFields(['currentPassword', 'newPassword']),
  asyncHandler(async (req, res) => {
    const { currentPassword, newPassword } = req.body;
    if (
      typeof currentPassword !== 'string' ||
      typeof newPassword !== 'string' ||
      currentPassword.length === 0 ||
      currentPassword.length > 1024
    ) {
      return res.status(400).render('account', { error: 'Enter your current and new passwords.', success: null });
    }
    const user = findUserById(req.user.id);
    if (!(await confirmPassword(user, currentPassword))) {
      logFailure(req, 'USER_PASSWORD_CHANGE_FAILURE', user.id, { reason: 'incorrect_current_password' });
      return rejectReauth(req, res, 'account', { error: 'Current password is incorrect.', success: null });
    }
    const policyError =
      validatePassword(newPassword, user) ||
      (newPassword === currentPassword ? 'New password must be different from the current one.' : null);
    if (policyError) return res.status(400).render('account', { error: policyError, success: null });

    db.prepare('UPDATE users SET password = ? WHERE id = ?').run(await hashPassword(newPassword), user.id);
    revokeAllSessions(user.id);
    await establishSession(req, findUserById(user.id));
    logSecurityEvent(req, {
      event: 'USER_PASSWORD_CHANGED',
      outcome: 'success',
      targetType: 'user',
      targetId: user.id,
    });
    res.locals.currentUser = req.user;
    res.render('account', { error: null, success: 'Password updated. All other sessions have been signed out.' });
  })
);

router.get(
  '/account/mfa',
  requireLogin,
  asyncHandler(async (req, res) => {
    const required = Boolean(req.query.required);
    if (req.user.mfa_enabled) return res.render('mfa', { enabled: true, required, error: null });
    req.session.mfaSetupSecret ||= mfa.generateSecret();
    const qrCode = await mfa.qrCodeFor(req.user.email, req.session.mfaSetupSecret);
    res.render('mfa', { enabled: false, required, error: null, qrCode, secret: req.session.mfaSetupSecret });
  })
);

router.post(
  '/account/mfa/enable',
  requireLogin,
  allowBodyFields(['code', 'password']),
  asyncHandler(async (req, res) => {
    if (req.user.mfa_enabled) return res.redirect('/account/mfa');
    const secret = req.session.mfaSetupSecret;
    const retry = async (error) => ({
      enabled: false, required: false, error, secret, qrCode: secret ? await mfa.qrCodeFor(req.user.email, secret) : null,
    });
    if (!(await confirmPassword(findUserById(req.user.id), req.body.password))) {
      logFailure(req, 'USER_MFA_ENABLE_FAILURE', req.user.id, { reason: 'reauth_failed' });
      return rejectReauth(req, res, 'mfa', await retry('Password is incorrect.'));
    }
    const { value: code, error } = validateMfaCodeInput(req.body.code);
    const step = error ? null : mfa.matchStep(code, secret);
    if (step === null) {
      logFailure(req, 'USER_MFA_ENABLE_FAILURE', req.user.id, { reason: 'invalid_mfa_code' });
      return res.status(400).render('mfa', await retry('Invalid code. Try again.'));
    }
    db.prepare('UPDATE users SET mfa_secret = ?, mfa_enabled = 1, mfa_last_step = ? WHERE id = ?').run(secret, step, req.user.id);
    revokeAllSessions(req.user.id);
    await establishSession(req, findUserById(req.user.id));
    logSecurityEvent(req, {
      event: 'USER_MFA_ENABLED',
      outcome: 'success',
      targetType: 'user',
      targetId: req.user.id,
    });
    res.redirect('/account/mfa');
  })
);

router.post(
  '/account/mfa/disable',
  requireLogin,
  allowBodyFields(['password', 'code']),
  asyncHandler(async (req, res) => {
    const user = findUserById(req.user.id);
    if (user.role === 'admin') {
      return res.status(400).render('mfa', { enabled: true, required: false, error: 'Admins must keep MFA enabled.' });
    }
    const failure = { enabled: true, required: false, error: 'Password or code is incorrect.' };
    if (!(await confirmPassword(user, req.body.password))) {
      logFailure(req, 'USER_MFA_DISABLE_FAILURE', user.id, { reason: 'reauth_failed' });
      return rejectReauth(req, res, 'mfa', failure);
    }
    const { value: code, error } = validateMfaCodeInput(req.body.code);
    if (error || !claimAttempt(user.id, 'mfa') || !mfa.consumeCode(code, user)) {
      logFailure(req, 'USER_MFA_DISABLE_FAILURE', user.id, { reason: 'invalid_mfa_code' });
      return res.status(400).render('mfa', failure);
    }
    clearFailedAttempts(user.id, 'mfa');
    db.prepare('UPDATE users SET mfa_secret = NULL, mfa_enabled = 0, mfa_last_step = NULL WHERE id = ?').run(user.id);
    revokeAllSessions(user.id);
    await establishSession(req, findUserById(user.id));
    logSecurityEvent(req, {
      event: 'USER_MFA_DISABLED',
      outcome: 'success',
      targetType: 'user',
      targetId: user.id,
    });
    res.redirect('/account/mfa');
  })
);

module.exports = router;
