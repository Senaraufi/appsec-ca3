const { logSecurityEvent } = require('../security/logger');

function requireLogin(req, res, next) {
  if (!req.user) return res.redirect('/login');
  next();
}

function requireRole(...roles) {
  return (req, res, next) => {
    if (!req.user) return res.redirect('/login');
    if (!roles.includes(req.user.role)) {
      res.locals.securityLogged403 = true;
      logSecurityEvent(req, {
        event: 'AUTH_ACCESS_DENIED',
        outcome: 'denied',
        details: { requiredRoles: roles },
      });
      return res.status(403).render('error', { message: 'You do not have access to this page.' });
    }
    next();
  };
}

function requireMfa(req, res, next) {
  if (!req.user.mfa_enabled) return res.redirect('/account/mfa?required=1');
  next();
}

module.exports = { requireLogin, requireRole, requireMfa };
