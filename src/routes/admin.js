const express = require('express');
const db = require('../db');
const asyncHandler = require('../middleware/async');
const { requireRole, requireMfa } = require('../middleware/auth');
const { revokeAllSessions } = require('../security/session');
const { reauthenticate } = require('../security/reauth');
const { authoriseRide } = require('../security/access');

const router = express.Router();
router.use(requireRole('admin'), requireMfa);

const ROLES = ['rider', 'driver', 'admin'];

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

const findUser = (id) => db.prepare('SELECT id, role FROM users WHERE id = ?').get(id);

router.get('/', (req, res) => renderDashboard(res));

// SEC-03: role changes need the admin's password and can never leave the system without an admin.
router.post(
  '/users/:id/role',
  asyncHandler(async (req, res) => {
    const { role } = req.body;
    if (!ROLES.includes(role)) return renderDashboard(res, 400, 'Invalid role.');
    if (!findUser(req.params.id)) return renderDashboard(res, 404, 'User not found.');

    const auth = await reauthenticate(req, res, req.body.password);
    if (auth === 'locked') return;
    if (auth === 'wrong') return renderDashboard(res, 403, 'Password is incorrect.');

    // The last-admin check and the update are one statement, so two admins demoting each other
    // at the same moment cannot both succeed.
    const result = db
      .prepare(
        `UPDATE users SET role = @role WHERE id = @id
           AND (role <> 'admin' OR @role = 'admin' OR (SELECT COUNT(*) FROM users WHERE role = 'admin') > 1)`
      )
      .run({ role, id: req.params.id });
    if (result.changes !== 1) return renderDashboard(res, 409, 'The last admin cannot be demoted.');

    revokeAllSessions(req.params.id);
    res.redirect('/admin');
  })
);

// SEC-03: deleting a user needs the admin's password; admins cannot delete themselves or the last admin.
router.post(
  '/users/:id/delete',
  asyncHandler(async (req, res) => {
    if (Number(req.params.id) === req.user.id) {
      return renderDashboard(res, 400, 'You cannot delete your own account.');
    }
    if (!findUser(req.params.id)) return renderDashboard(res, 404, 'User not found.');

    const auth = await reauthenticate(req, res, req.body.password);
    if (auth === 'locked') return;
    if (auth === 'wrong') return renderDashboard(res, 403, 'Password is incorrect.');

    const result = db
      .prepare(
        `DELETE FROM users WHERE id = @id AND id <> @self
           AND (role <> 'admin' OR (SELECT COUNT(*) FROM users WHERE role = 'admin') > 1)`
      )
      .run({ id: req.params.id, self: req.user.id });
    if (result.changes !== 1) return renderDashboard(res, 409, 'The last admin cannot be deleted.');
    res.redirect('/admin');
  })
);

router.post('/rides/:id/delete', authoriseRide('delete'), (req, res) => {
  db.prepare('DELETE FROM rides WHERE id = ?').run(req.ride.id);
  res.redirect('/admin');
});

module.exports = router;
