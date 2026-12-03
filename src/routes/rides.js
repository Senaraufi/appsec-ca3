const express = require('express');
const db = require('../db');
const { estimateFare } = require('../fare');
const { requireLogin, requireRole } = require('../middleware/auth');
const { authoriseRide, rideActionsFor, riderNameFor } = require('../security/access');
const { allowBodyFields, validateIdParam, validateRideInput } = require('../security/validation');
const { logSecurityEvent } = require('../security/logger');

const router = express.Router();
router.param('id', validateIdParam);

router.get('/', requireRole('rider'), (req, res) => {
  const rides = db
    .prepare(
      `SELECT rides.*, users.name AS driver_name FROM rides
       LEFT JOIN users ON users.id = rides.driver_id
       WHERE rider_id = ? ORDER BY rides.created_at DESC`
    )
    .all(req.user.id);
  res.render('rides/index', { rides });
});

router.get('/new', requireRole('rider'), (req, res) => {
  res.render('rides/form', { ride: {}, action: '/rides', error: null });
});

router.post('/', requireRole('rider'), allowBodyFields(['pickup', 'dropoff', 'notes']), (req, res) => {
  const { value, error } = validateRideInput(req.body);
  if (error) {
    return res.status(400).render('rides/form', { ride: req.body, action: '/rides', error });
  }
  const { pickup, dropoff, notes } = value;
  const result = db
    .prepare('INSERT INTO rides (rider_id, pickup, dropoff, notes, fare) VALUES (?, ?, ?, ?, ?)')
    .run(req.user.id, pickup, dropoff, notes, estimateFare(pickup, dropoff));
  res.redirect(`/rides/${result.lastInsertRowid}`);
});

// SEC-03: was requireLogin only, so any logged-in user could read any ride by changing the ID.
router.get('/:id', requireLogin, authoriseRide('view'), (req, res) => {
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
    .get(req.ride.id);
  ride.rider_name = riderNameFor(req.user, ride, ride.rider_name);
  res.render('rides/show', { ride, can: rideActionsFor(req.user, ride) });
});

router.get('/:id/edit', requireRole('rider'), authoriseRide('edit'), (req, res) => {
  res.render('rides/form', { ride: req.ride, action: `/rides/${req.ride.id}`, error: null });
});

router.post('/:id', requireRole('rider'), allowBodyFields(['pickup', 'dropoff', 'notes']), authoriseRide('edit'), (req, res) => {
  const { ride } = req;
  const { value, error } = validateRideInput(req.body);
  if (error) {
    return res.status(400).render('rides/form', { ride: { ...ride, ...req.body }, action: `/rides/${ride.id}`, error });
  }
  const { pickup, dropoff, notes } = value;
  // Ownership and status repeated in SQL: defence in depth and no gap between check and write.
  db.prepare(`UPDATE rides SET pickup = ?, dropoff = ?, notes = ?, fare = ? WHERE id = ? AND rider_id = ? AND status = 'requested'`).run(
    pickup, dropoff, notes, estimateFare(pickup, dropoff), ride.id, req.user.id
  );
  res.redirect(`/rides/${ride.id}`);
});

router.post('/:id/cancel', requireRole('rider'), allowBodyFields([]), authoriseRide('cancel'), (req, res) => {
  db.prepare(`UPDATE rides SET status = 'cancelled' WHERE id = ? AND rider_id = ? AND status IN ('requested', 'accepted')`).run(
    req.ride.id, req.user.id
  );
  res.redirect('/rides');
});

router.post('/:id/delete', requireRole('rider'), allowBodyFields([]), authoriseRide('delete'), (req, res) => {
  const result = db
    .prepare(`DELETE FROM rides WHERE id = ? AND rider_id = ? AND status IN ('requested', 'cancelled')`)
    .run(req.ride.id, req.user.id);
  if (result.changes > 0) {
    logSecurityEvent(req, {
      event: 'RIDE_DELETED',
      outcome: 'success',
      targetType: 'ride',
      targetId: req.ride.id,
      details: { deletedBy: 'rider' },
    });
  }
  res.redirect('/rides');
});

module.exports = router;
