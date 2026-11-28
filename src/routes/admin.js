const express = require('express');
const db = require('../db');
const { requireRole, requireMfa } = require('../middleware/auth');
const { revokeAllSessions } = require('../security/session');

const router = express.Router();
router.use(requireRole('admin'), requireMfa);

router.get('/', (req, res) => {
  const users = db.prepare('SELECT id, name, email, role, created_at FROM users ORDER BY id').all();
  const rides = db
    .prepare(
      `SELECT rides.*, r.name AS rider_name, d.name AS driver_name FROM rides
       JOIN users r ON r.id = rides.rider_id
       LEFT JOIN users d ON d.id = rides.driver_id
       ORDER BY rides.created_at DESC`
    )
    .all();
  res.render('admin/index', { users, rides });
});

router.post('/users/:id/role', (req, res) => {
  const { role } = req.body;
  if (!['rider', 'driver', 'admin'].includes(role)) {
    return res.status(400).render('error', { message: 'Invalid role.' });
  }
  db.prepare('UPDATE users SET role = ? WHERE id = ?').run(role, req.params.id);
  revokeAllSessions(req.params.id);
  res.redirect('/admin');
});

router.post('/users/:id/delete', (req, res) => {
  if (Number(req.params.id) === req.user.id) {
    return res.status(400).render('error', { message: 'You cannot delete your own account.' });
  }
  db.prepare('DELETE FROM users WHERE id = ?').run(req.params.id);
  res.redirect('/admin');
});

router.post('/rides/:id/delete', (req, res) => {
  db.prepare('DELETE FROM rides WHERE id = ?').run(req.params.id);
  res.redirect('/admin');
});

module.exports = router;
