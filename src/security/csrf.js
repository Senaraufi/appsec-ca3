// SEC-04: protection against cross-site request forgery (CSRF).
//
// Two independent checks on every state-changing request (anything other than GET/HEAD/OPTIONS):
//  1. Origin check: if the browser says where the request came from (Origin, or Referer when
//     Origin is absent), it must be this application's own origin. This blocks other sites and
//     other ports on the same host (which SameSite=Strict treats as "same site").
//  2. Synchroniser token: the request must carry the secret token stored in the user's session,
//     in a hidden `_csrf` form field (or `X-CSRF-Token` header). Another site cannot read it.
//
// Tokens live in the server-side session. Visitors who are not logged in get a short-lived
// anonymous session when the login or register page is shown, so those forms are protected too
// (login CSRF). The session ID is regenerated at login, MFA and password change (SEC-02); the new
// session starts without a token, so a fresh token is issued automatically on the next page.
const crypto = require('crypto');
const { rateLimit } = require('express-rate-limit');
const config = require('../config');
const { logSecurityEvent } = require('./logger');

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);
const FIELD = '_csrf';
const HEADER = 'x-csrf-token';

// Created only when a page actually renders a form (templates call csrfToken()), not on every request.
function issueToken(req) {
  if (!req.session.csrfToken) req.session.csrfToken = crypto.randomBytes(32).toString('base64url');
  return req.session.csrfToken;
}

function expectedOrigin(req) {
  return config.appOrigin || `${req.protocol}://${req.get('host')}`;
}

// Returns a reason string if the request is cross-origin, otherwise null.
// Rule when neither Origin nor Referer is sent (non-browser clients, some privacy tools):
// allowed through to the token check, which still has to pass.
function originProblem(req) {
  const expected = expectedOrigin(req);
  const origin = req.get('origin');
  if (origin !== undefined) return origin === expected ? null : 'origin-mismatch';
  const referer = req.get('referer');
  if (referer === undefined) return null;
  try {
    return new URL(referer).origin === expected ? null : 'referer-mismatch';
  } catch {
    return 'referer-invalid';
  }
}

function tokenProblem(req) {
  const expected = req.session && req.session.csrfToken;
  const supplied = (req.body && req.body[FIELD]) ?? req.get(HEADER);
  if (typeof expected !== 'string') return 'no-session-token';
  if (typeof supplied !== 'string') return 'token-missing'; // also rejects duplicated fields (arrays)
  const a = Buffer.from(supplied);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return 'token-mismatch';
  return null;
}

// One place for every CSRF rejection. Logged as its own event (SEC-06 tamper-evident log);
// the token values are never logged, and the reason is deliberately not shown to the client.
function rejectCsrf(req, res, reason) {
  res.locals.securityLogged403 = true; // stops the generic 403 hook in app.js logging it twice
  logSecurityEvent(req, {
    event: 'CSRF_REJECTED',
    outcome: 'denied',
    details: { reason, origin: req.get('origin') || req.get('referer') || null },
  });
  return res.status(403).render('error', { message: 'This request could not be verified. Reload the page and try again.' });
}

function csrfProtection(req, res, next) {
  res.locals.csrfToken = () => issueToken(req);
  if (SAFE_METHODS.has(req.method)) return next();
  const reason = originProblem(req) || tokenProblem(req);
  if (reason) return rejectCsrf(req, res, reason);
  next();
}

// Anonymous sessions cost a database row each. Limit how many one IP can create; requests that
// already have a token in their session are not counted.
const anonymousSessionLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 50,
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  skip: (req) => Boolean(req.session && req.session.csrfToken),
  handler: (req, res) => res.status(429).type('text').send('Too many requests. Please wait and try again later.'),
});

module.exports = { csrfProtection, anonymousSessionLimiter, issueToken, FIELD, HEADER };
