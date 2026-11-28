const crypto = require('crypto');
const argon2 = require('argon2');

// OWASP Password Storage Cheat Sheet minimum for Argon2id: m=19 MiB, t=2, p=1.
const ARGON2_OPTIONS = { type: argon2.argon2id, memoryCost: 19456, timeCost: 2, parallelism: 1 };
const LEGACY_SHA256 = /^[a-f0-9]{64}$/;

let dummyHashPromise;

function hashPassword(password) {
  return argon2.hash(password, ARGON2_OPTIONS);
}

async function verifyPassword(password, storedHash) {
  if (LEGACY_SHA256.test(storedHash)) {
    const candidate = crypto.createHash('sha256').update(password).digest();
    return crypto.timingSafeEqual(candidate, Buffer.from(storedHash, 'hex'));
  }
  try {
    return await argon2.verify(storedHash, password);
  } catch {
    return false;
  }
}

function needsRehash(storedHash) {
  return LEGACY_SHA256.test(storedHash) || argon2.needsRehash(storedHash, ARGON2_OPTIONS);
}

// Spend the same work as a real verification so unknown emails can't be detected by timing.
async function simulatePasswordCheck(password) {
  dummyHashPromise ||= hashPassword(crypto.randomBytes(32).toString('hex'));
  await argon2.verify(await dummyHashPromise, password).catch(() => false);
}

module.exports = { hashPassword, verifyPassword, needsRehash, simulatePasswordCheck };
