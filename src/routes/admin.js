const express = require('express');
const db = require('../db');
const asyncHandler = require('../middleware/async');
const { requireRole, requireMfa } = require('../middleware/auth');
const { revokeAllSessions } = require('../security/session');
const { reauthenticate } = require('../security/reauth');
const { authoriseRide } = require('../security/access');
const { allowBodyFields, validateIdParam, validateRoleInput } = require('../security/validation');
const { logSecurityEvent, verifyAuditChain } = require('../security/logger');

const router = express.Router();
router.use(requireRole('admin'), requireMfa);
router.param('id', validateIdParam);

function renderDashboard(res, status = 200, error = null) {
  const users = db.prepare('SELECT id, name, email, role, created_at FROM users ORDER BY id').all();
  const rides = db
    .prepare(
      `SELECT rides.*, r.name AS rider_name, d.name AS driver_name FROM rides
       JOIN users r ON r.id = rides.rider_id
       LEFT JOIN users d ON d.id = rides.driver_id
       ORDER BY rides.created_at DESC`
    )
    .all();
  res.status(status).render('admin/index', { users, rides, error });
}

const findUser = (id) => db.prepare('SELECT id, email, role FROM users WHERE id = ?').get(id);

router.get('/', (req, res) => renderDashboard(res));

router.get('/audit', (req, res) => {
  const events = db.prepare('SELECT * FROM security_events ORDER BY id DESC LIMIT 100').all();
  const chainStatus = verifyAuditChain();
  res.render('admin/audit', { events, chainStatus });
});

// SEC-03 + SEC-05 + SEC-06: role changes validate input, require admin password, protect last admin, and audit-log.
router.post(
  '/users/:id/role',
  allowBodyFields(['role', 'password']),
  asyncHandler(async (req, res) => {
    const { value, error } = validateRoleInput(req.body);
    if (error) return renderDashboard(res, 400, error);

    const target = findUser(req.validatedId);
    if (!target) return renderDashboard(res, 404, 'User not found.');

    const auth = await reauthenticate(req, res, req.body.password);
    if (auth === 'locked') {
      logSecurityEvent(req, {
        event: 'AUTH_ACCOUNT_LOCKOUT',
        outcome: 'locked',
        targetType: 'user',
        targetId: req.user.id,
        details: { trigger: 'admin_reauth_failures' },
      });
      return;
    }
    if (auth === 'wrong') {
      res.locals.securityLogged403 = true;
      logSecurityEvent(req, {
        event: 'AUTH_ACCESS_DENIED',
        outcome: 'denied',
        targetType: 'user',
        targetId: target.id,
        details: { reason: 'admin_reauth_failed', action: 'role_change' },
      });
      return renderDashboard(res, 403, 'Password is incorrect.');
    }

    // The last-admin check and the update are one statement, so two admins demoting each other
    // at the same moment cannot both succeed.
    const result = db
      .prepare(
        `UPDATE users SET role = @role WHERE id = @id
           AND (role <> 'admin' OR @role = 'admin' OR (SELECT COUNT(*) FROM users WHERE role = 'admin') > 1)`
      )
      .run({ role: value.role, id: req.validatedId });
    if (result.changes !== 1) {
      logSecurityEvent(req, {
        event: 'ADMIN_LAST_ADMIN_PROTECTED',
        outcome: 'denied',
        targetType: 'user',
        targetId: target.id,
        details: { action: 'demote_last_admin' },
      });
      return renderDashboard(res, 409, 'The last admin cannot be demoted.');
    }

    revokeAllSessions(req.validatedId);
    logSecurityEvent(req, {
      event: 'USER_ROLE_CHANGED',
      outcome: 'success',
      targetType: 'user',
      targetId: target.id,
      details: { targetEmail: target.email, previousRole: target.role, newRole: value.role },
    });
    res.redirect('/admin');
  })
);

// SEC-03 + SEC-05 + SEC-06: deleting a user validates ID/body, needs admin password, protects last admin, and audit-logs.
router.post(
  '/users/:id/delete',
  allowBodyFields(['password']),
  asyncHandler(async (req, res) => {
    if (req.validatedId === req.user.id) {
      return renderDashboard(res, 400, 'You cannot delete your own account.');
    }
    const target = findUser(req.validatedId);
    if (!target) return renderDashboard(res, 404, 'User not found.');

    const auth = await reauthenticate(req, res, req.body.password);
    if (auth === 'locked') {
      logSecurityEvent(req, {
        event: 'AUTH_ACCOUNT_LOCKOUT',
        outcome: 'locked',
        targetType: 'user',
        targetId: req.user.id,
        details: { trigger: 'admin_reauth_failures' },
      });
      return;
    }
    if (auth === 'wrong') {
      res.locals.securityLogged403 = true;
      logSecurityEvent(req, {
        event: 'AUTH_ACCESS_DENIED',
        outcome: 'denied',
        targetType: 'user',
        targetId: target.id,
        details: { reason: 'admin_reauth_failed', action: 'user_delete' },
      });
      return renderDashboard(res, 403, 'Password is incorrect.');
    }

    const result = db
      .prepare(
        `DELETE FROM users WHERE id = @id AND id <> @self
           AND (role <> 'admin' OR (SELECT COUNT(*) FROM users WHERE role = 'admin') > 1)`
      )
      .run({ id: req.validatedId, self: req.user.id });
    if (result.changes !== 1) {
      logSecurityEvent(req, {
        event: 'ADMIN_LAST_ADMIN_PROTECTED',
        outcome: 'denied',
        targetType: 'user',
        targetId: target.id,
        details: { action: 'delete_last_admin' },
      });
      return renderDashboard(res, 409, 'The last admin cannot be deleted.');
    }

    logSecurityEvent(req, {
      event: 'USER_DELETED',
      outcome: 'success',
      targetType: 'user',
      targetId: req.validatedId,
      details: { deletedEmail: target.email, deletedRole: target.role },
    });
    res.redirect('/admin');
  })
);

router.post('/rides/:id/delete', allowBodyFields([]), authoriseRide('delete'), (req, res) => {
  const result = db.prepare('DELETE FROM rides WHERE id = ?').run(req.ride.id);
  if (result.changes > 0) {
    logSecurityEvent(req, {
      event: 'RIDE_DELETED',
      outcome: 'success',
      targetType: 'ride',
      targetId: req.ride.id,
      details: { deletedBy: 'admin' },
    });
  }
  res.redirect('/admin');
});

module.exports = router;
