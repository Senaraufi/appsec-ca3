const config = require('./config');
const crypto = require('crypto');
const path = require('path');
const express = require('express');
const { sessionMiddleware, loadSessionUser } = require('./security/session');
const { BODY_LIMIT, PARAMETER_LIMIT, rejectParameterPollution } = require('./security/validation');
const { logSecurityEvent } = require('./security/logger');
const { csrfProtection } = require('./security/csrf');

const authRoutes = require('./routes/auth');
const rideRoutes = require('./routes/rides');
const driverRoutes = require('./routes/driver');
const adminRoutes = require('./routes/admin');

const app = express();

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, '..', 'views'));
app.disable('x-powered-by');

// SEC-04: the app may not be framed by any other page (clickjacking), including same-site pages.
// Sec-05: Also a second XSS layer behind EJS escaping: only same-origin scripts and nonce'd inline blocks may run.
app.use((req, res, next) => {
  const nonce = crypto.randomBytes(16).toString('base64');
  res.locals.cspNonce = nonce;

  res.set('X-Frame-Options', 'DENY');
  res.set(
    'Content-Security-Policy',
    [
      "default-src 'self'",
      `script-src 'self' 'nonce-${nonce}'`,
      "style-src 'self'",
      "img-src 'self' data:",
      "object-src 'none'",
      "base-uri 'none'",
      "form-action 'self'",
      "frame-ancestors 'none'",
    ].join('; ')
  );
  next();
});

app.use((req, res, next) => {
  res.locals.currentUser = null;
  res.set('X-Content-Type-Options', 'nosniff');
  next();
});

app.use(express.urlencoded({ extended: false, limit: BODY_LIMIT, parameterLimit: PARAMETER_LIMIT }));
app.use(express.static(path.join(__dirname, '..', 'public')));

app.use(sessionMiddleware);
app.use(loadSessionUser);
app.use((req, res, next) => {
  res.on('finish', () => {
    if (res.statusCode === 403 && !res.locals.securityLogged403) {
      logSecurityEvent(req, {
        event: 'AUTH_ACCESS_DENIED',
        outcome: 'denied',
        details: { statusCode: 403 },
      });
    }
  });
  next();
});
// SEC-04: before the pollution check, so a duplicated _csrf field is a CSRF failure (403, logged).
app.use(csrfProtection);
app.use(rejectParameterPollution);

app.get('/', (req, res) => {
  const user = req.user;
  if (!user) return res.redirect('/login');
  if (user.role === 'admin') return res.redirect('/admin');
  if (user.role === 'driver') return res.redirect('/driver');
  res.redirect('/rides');
});

app.use(authRoutes);
app.use('/rides', rideRoutes);
app.use('/driver', driverRoutes);
app.use('/admin', adminRoutes);

app.use((req, res) => {
  res.status(404).render('error', { message: 'Page not found.' });
});

app.use((err, req, res, next) => {
  if (res.headersSent) return next(err);

  if (err && (err.status === 413 || err.type === 'entity.too.large' || err.type === 'parameters.too.many')) {
    logSecurityEvent(req, {
      event: 'INPUT_LIMIT_EXCEEDED',
      outcome: 'rejected',
      details: { errorType: err.type || 'payload_too_large' },
    });
    return res.status(413).render('error', {
      message: 'Request payload is too large or contains too many parameters.',
    });
  }

  if (err && err.status === 400) {
    logSecurityEvent(req, {
      event: 'INPUT_MALFORMED_BODY',
      outcome: 'rejected',
      details: { errorType: err.type || 'bad_request' },
    });
    return res.status(400).render('error', { message: 'Malformed request.' });
  }

  const errorId = crypto.randomBytes(4).toString('hex');
  logSecurityEvent(req, {
    event: 'SERVER_ERROR',
    outcome: 'error',
    details: {
      errorId,
      errorName: err && err.name ? err.name : 'Error',
      reason: err && err.message ? err.message : 'Unhandled server error',
    },
  });
  return res.status(500).render('error', {
    message: `An unexpected error occurred. Reference: ${errorId}`,
  });
});

module.exports = app;
