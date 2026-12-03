const { authenticator } = require('otplib');
const QRCode = require('qrcode');
const db = require('../db');
const config = require('../config');

authenticator.options = { window: 1 };

function generateSecret() {
  return authenticator.generateSecret();
}

function qrCodeFor(email, secret) {
  return QRCode.toDataURL(authenticator.keyuri(email, config.mfaIssuer, secret));
}

const STEP_MS = 30 * 1000;

// Returns the 30-second time step the code belongs to, or null if the code is not valid.
function matchStep(code, secret) {
  const token = String(code || '').replace(/\s+/g, '');
  if (!/^\d{6}$/.test(token) || !secret) return null;
  const now = Date.now();
  const delta = authenticator.clone({ epoch: now }).checkDelta(token, secret);
  return delta === null ? null : Math.floor(now / STEP_MS) + delta;
}

// Accepts a code only if its time step is newer than the last one used, so a code cannot be replayed.
function consumeCode(code, user) {
  const step = matchStep(code, user.mfa_secret);
  if (step === null) return false;
  const result = db
    .prepare('UPDATE users SET mfa_last_step = ? WHERE id = ? AND (mfa_last_step IS NULL OR mfa_last_step < ?)')
    .run(step, user.id, step);
  return result.changes === 1;
}

module.exports = { generateSecret, qrCodeFor, matchStep, consumeCode };
