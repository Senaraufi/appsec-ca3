const { authenticator } = require('otplib');
const QRCode = require('qrcode');
const config = require('../config');

authenticator.options = { window: 1 };

function generateSecret() {
  return authenticator.generateSecret();
}

function qrCodeFor(email, secret) {
  return QRCode.toDataURL(authenticator.keyuri(email, config.mfaIssuer, secret));
}

function verifyCode(code, secret) {
  const token = String(code || '').replace(/\s+/g, '');
  if (!/^\d{6}$/.test(token) || !secret) return false;
  return authenticator.verify({ token, secret });
}

module.exports = { generateSecret, qrCodeFor, verifyCode };
