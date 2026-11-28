const express = require('express');
const db = require('../db');
const { estimateFare } = require('../fare');
const { requireLogin, requireRole } = require('../middleware/auth');

const router = express.Router();

router.get('/', requireRole('rider'), (req, res) => {
  const rides = db
    .prepare(
      `SELECT rides.*, users.name AS driver_name FROM rides
       LEFT JOIN users ON users.id = rides.driver_id
       WHERE rider_id = ? ORDER BY rides.created_at DESC`
    )
    .all(req.session.user.id);
  res.render('rides/index', { rides });
});

router.get('/new', requireRole('rider'), (req, res) => {
  res.render('rides/form', { ride: {}, action: '/rides', error: null });
});

router.post('/', requireRole('rider'), (req, res) => {
  const { pickup, dropoff, notes } = req.body;
  if (!pickup || !dropoff) {
    return res.status(400).render('rides/form', { ride: req.body, action: '/rides', error: 'Pickup and drop-off are required.' });
  }
  const result = db
    .prepare('INSERT INTO rides (rider_id, pickup, dropoff, notes, fare) VALUES (?, ?, ?, ?, ?)')
    .run(req.session.user.id, pickup, dropoff, notes, estimateFare(pickup, dropoff));
  res.redirect(`/rides/${result.lastInsertRowid}`);
});

router.get('/:id', requireLogin, (req, res) => {
  const ride = db
    .prepare(
      `SELECT rides.*, r.name AS rider_name, d.name AS driver_name,
              v.make, v.model, v.plate, v.colour
       FROM rides
       JOIN users r ON r.id = rides.rider_id
       LEFT JOIN users d ON d.id = rides.driver_id
       LEFT JOIN vehicles v ON v.driver_id = rides.driver_id
       WHERE rides.id = ?`
    )
    .get(req.params.id);
  if (!ride) return res.status(404).render('error', { message: 'Ride not found.' });
  res.render('rides/show', { ride });
});

router.get('/:id/edit', requireRole('rider'), (req, res) => {
  const ride = db.prepare('SELECT * FROM rides WHERE id = ? AND rider_id = ?').get(req.params.id, req.session.user.id);
  if (!ride) return res.status(404).render('error', { message: 'Ride not found.' });
  if (ride.status !== 'requested') {
    return res.status(400).render('error', { message: 'Only requested rides can be edited.' });
  }
  res.render('rides/form', { ride, action: `/rides/${ride.id}`, error: null });
});

router.post('/:id', requireRole('rider'), (req, res) => {
  const { pickup, dropoff, notes } = req.body;
  const ride = db.prepare('SELECT * FROM rides WHERE id = ? AND rider_id = ?').get(req.params.id, req.session.user.id);
  if (!ride) return res.status(404).render('error', { message: 'Ride not found.' });
  if (ride.status !== 'requested') {
    return res.status(400).render('error', { message: 'Only requested rides can be edited.' });
  }
  if (!pickup || !dropoff) {
    return res.status(400).render('rides/form', { ride: { ...ride, ...req.body }, action: `/rides/${ride.id}`, error: 'Pickup and drop-off are required.' });
  }
  db.prepare('UPDATE rides SET pickup = ?, dropoff = ?, notes = ?, fare = ? WHERE id = ?').run(
    pickup, dropoff, notes, estimateFare(pickup, dropoff), ride.id
  );
  res.redirect(`/rides/${ride.id}`);
});

router.post('/:id/cancel', requireRole('rider'), (req, res) => {
  db.prepare(`UPDATE rides SET status = 'cancelled' WHERE id = ? AND rider_id = ? AND status IN ('requested', 'accepted')`).run(
    req.params.id, req.session.user.id
  );
  res.redirect('/rides');
});

router.post('/:id/delete', requireRole('rider'), (req, res) => {
  db.prepare(`DELETE FROM rides WHERE id = ? AND rider_id = ? AND status IN ('requested', 'cancelled')`).run(
    req.params.id, req.session.user.id
  );
  res.redirect('/rides');
});

module.exports = router;
