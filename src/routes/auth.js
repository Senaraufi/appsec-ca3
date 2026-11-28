const express = require('express');
const db = require('../db');
const asyncHandler = require('../middleware/async');
const { requireLogin } = require('../middleware/auth');
const { hashPassword, verifyPassword, needsRehash, simulatePasswordCheck } = require('../passwords');
const { validatePassword } = require('../security/password-policy');
const { isLocked, recordFailedAttempt, clearFailedAttempts } = require('../security/lockout');
const { loginLimiter, mfaLimiter, registerLimiter } = require('../security/rate-limit');
const { establishSession, endSession, revokeAllSessions } = require('../security/session');
const mfa = require('../security/mfa');

const router = express.Router();

const INVALID_LOGIN = 'Invalid email or password.';
const MFA_PENDING_TTL_MS = 5 * 60 * 1000;
const MAX_MFA_ATTEMPTS = 5;
const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

const normaliseEmail = (email) => String(email || '').trim().toLowerCase();
const findUserByEmail = (email) => db.prepare('SELECT * FROM users WHERE lower(email) = ?').get(email);
const findUserById = (id) => db.prepare('SELECT * FROM users WHERE id = ?').get(id);

router.get('/register', (req, res) => {
  res.render('register', { error: null });
});

router.post(
  '/register',
  registerLimiter,
  asyncHandler(async (req, res) => {
    const name = String(req.body.name || '').trim();
    const email = normaliseEmail(req.body.email);
    const { password, role } = req.body;
    if (!name || !EMAIL_PATTERN.test(email) || !['rider', 'driver'].includes(role)) {
      return res.status(400).render('register', { error: 'Enter your name, a valid email and a role.' });
    }
    const policyError = validatePassword(password, { email, name });
    if (policyError) return res.status(400).render('register', { error: policyError });
    if (findUserByEmail(email)) {
      return res.status(400).render('register', { error: 'Registration failed. If you already have an account, log in instead.' });
    }
    const result = db
      .prepare('INSERT INTO users (name, email, password, role) VALUES (?, ?, ?, ?)')
      .run(name, email, await hashPassword(password), role);
    await establishSession(req, findUserById(result.lastInsertRowid));
    res.redirect('/');
  })
);

router.get('/login', (req, res) => {
  const notice = req.query.expired ? 'Your session has ended. Please log in again.' : null;
  res.render('login', { error: null, notice });
});

router.post(
  '/login',
  loginLimiter,
  asyncHandler(async (req, res) => {
    const email = normaliseEmail(req.body.email);
    const password = String(req.body.password || '');
    const user = findUserByEmail(email);

    if (!user || isLocked(user)) {
      await simulatePasswordCheck(password);
      return res.status(401).render('login', { error: INVALID_LOGIN, notice: null });
    }
    if (!(await verifyPassword(password, user.password))) {
      recordFailedAttempt(user.id);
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
  asyncHandler(async (req, res) => {
    const pending = req.session.mfaPending;
    const user = findUserById(pending.userId);
    if (!user || isLocked(user)) {
      return endSession(req, res, () => res.redirect('/login?expired=1'));
    }
    if (!mfa.verifyCode(req.body.code, user.mfa_secret)) {
      pending.attempts += 1;
      recordFailedAttempt(user.id);
      if (pending.attempts >= MAX_MFA_ATTEMPTS) {
        return endSession(req, res, () => res.redirect('/login?expired=1'));
      }
      return res.status(401).render('login-mfa', { error: 'Invalid authentication code.' });
    }
    clearFailedAttempts(user.id);
    await establishSession(req, user);
    res.redirect('/');
  })
);

router.post('/logout', (req, res) => {
  endSession(req, res, () => res.redirect('/login'));
});

router.post('/logout/all', requireLogin, (req, res) => {
  revokeAllSessions(req.user.id);
  endSession(req, res, () => res.redirect('/login'));
});

router.get('/account', requireLogin, (req, res) => {
  res.render('account', { error: null, success: null });
});

router.post(
  '/account/password',
  requireLogin,
  asyncHandler(async (req, res) => {
    const { currentPassword, newPassword } = req.body;
    const user = findUserById(req.user.id);
    if (!(await verifyPassword(String(currentPassword || ''), user.password))) {
      return res.status(400).render('account', { error: 'Current password is incorrect.', success: null });
    }
    const policyError =
      validatePassword(newPassword, user) ||
      (newPassword === currentPassword ? 'New password must be different from the current one.' : null);
    if (policyError) return res.status(400).render('account', { error: policyError, success: null });

    db.prepare('UPDATE users SET password = ? WHERE id = ?').run(await hashPassword(newPassword), user.id);
    revokeAllSessions(user.id);
    await establishSession(req, findUserById(user.id));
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
  asyncHandler(async (req, res) => {
    const secret = req.session.mfaSetupSecret;
    if (!mfa.verifyCode(req.body.code, secret)) {
      const qrCode = secret ? await mfa.qrCodeFor(req.user.email, secret) : null;
      return res
        .status(400)
        .render('mfa', { enabled: false, required: false, error: 'Invalid code. Try again.', qrCode, secret });
    }
    db.prepare('UPDATE users SET mfa_secret = ?, mfa_enabled = 1 WHERE id = ?').run(secret, req.user.id);
    revokeAllSessions(req.user.id);
    await establishSession(req, findUserById(req.user.id));
    res.redirect('/account/mfa');
  })
);

router.post(
  '/account/mfa/disable',
  requireLogin,
  asyncHandler(async (req, res) => {
    const user = findUserById(req.user.id);
    if (user.role === 'admin') {
      return res.status(400).render('mfa', { enabled: true, required: false, error: 'Admins must keep MFA enabled.' });
    }
    const passwordOk = await verifyPassword(String(req.body.password || ''), user.password);
    if (!passwordOk || !mfa.verifyCode(req.body.code, user.mfa_secret)) {
      return res.status(400).render('mfa', { enabled: true, required: false, error: 'Password or code is incorrect.' });
    }
    db.prepare('UPDATE users SET mfa_secret = NULL, mfa_enabled = 0 WHERE id = ?').run(user.id);
    revokeAllSessions(user.id);
    await establishSession(req, findUserById(user.id));
    res.redirect('/account/mfa');
  })
);

module.exports = router;
