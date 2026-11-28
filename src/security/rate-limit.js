const { rateLimit } = require('express-rate-limit');

function limiter({ windowMs, limit, view }) {
  return rateLimit({
    windowMs,
    limit,
    standardHeaders: 'draft-8',
    legacyHeaders: false,
    handler: (req, res) => {
      res.status(429).render(view, { error: 'Too many attempts. Please wait and try again later.', notice: null });
    },
  });
}

module.exports = {
  loginLimiter: limiter({ windowMs: 15 * 60 * 1000, limit: 20, view: 'login' }),
  mfaLimiter: limiter({ windowMs: 15 * 60 * 1000, limit: 20, view: 'login-mfa' }),
  registerLimiter: limiter({ windowMs: 60 * 60 * 1000, limit: 10, view: 'register' }),
};
