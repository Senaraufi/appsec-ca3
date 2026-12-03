const express = require('express');
const db = require('../db');
const { requireRole } = require('../middleware/auth');
const { authoriseRide, riderNameFor } = require('../security/access');
const { allowBodyFields, validateIdParam, validateVehicleInput } = require('../security/validation');
const { logSecurityEvent } = require('../security/logger');

const router = express.Router();
router.use(requireRole('driver'));
router.param('id', validateIdParam);

router.get('/', (req, res) => {
  const vehicle = db.prepare('SELECT * FROM vehicles WHERE driver_id = ?').get(req.user.id);
  const openRides = db
    .prepare(
      `SELECT rides.*, users.name AS rider_name FROM rides
       JOIN users ON users.id = rides.rider_id
       WHERE status = 'requested' ORDER BY rides.created_at`
    )
    .all()
    // SEC-03 data minimisation: open requests show the rider's first name only.
    .map((ride) => ({ ...ride, rider_name: riderNameFor(req.user, ride, ride.rider_name) }));
  const myRides = db
    .prepare(
      `SELECT rides.*, users.name AS rider_name FROM rides
       JOIN users ON users.id = rides.rider_id
       WHERE driver_id = ? ORDER BY rides.created_at DESC`
    )
    .all(req.user.id);
  res.render('driver/index', { vehicle, openRides, myRides });
});

router.post('/rides/:id/accept', allowBodyFields([]), authoriseRide('accept'), (req, res) => {
  const vehicle = db.prepare('SELECT id FROM vehicles WHERE driver_id = ?').get(req.user.id);
  if (!vehicle) {
    return res.status(400).render('error', { message: 'Add your vehicle before accepting rides.' });
  }
  db.prepare(`UPDATE rides SET driver_id = ?, status = 'accepted' WHERE id = ? AND status = 'requested'`).run(
    req.user.id, req.ride.id
  );
  res.redirect('/driver');
});

router.post('/rides/:id/complete', allowBodyFields([]), authoriseRide('complete'), (req, res) => {
  db.prepare(`UPDATE rides SET status = 'completed' WHERE id = ? AND driver_id = ? AND status = 'accepted'`).run(
    req.ride.id, req.user.id
  );
  res.redirect('/driver');
});

router.get('/vehicle', (req, res) => {
  const vehicle = db.prepare('SELECT * FROM vehicles WHERE driver_id = ?').get(req.user.id) || {};
  res.render('driver/vehicle', { vehicle, error: null });
});

router.post('/vehicle', allowBodyFields(['make', 'model', 'plate', 'colour']), (req, res) => {
  const { value, error } = validateVehicleInput(req.body);
  if (error) {
    return res.status(400).render('driver/vehicle', { vehicle: req.body, error });
  }
  const { make, model, plate, colour } = value;
  db.prepare(
    `INSERT INTO vehicles (driver_id, make, model, plate, colour) VALUES (?, ?, ?, ?, ?)
     ON CONFLICT(driver_id) DO UPDATE SET make = excluded.make, model = excluded.model,
       plate = excluded.plate, colour = excluded.colour`
  ).run(req.user.id, make, model, plate, colour);
  res.redirect('/driver');
});

router.post('/vehicle/delete', allowBodyFields([]), (req, res) => {
  const existing = db.prepare('SELECT id, plate FROM vehicles WHERE driver_id = ?').get(req.user.id);
  const result = db.prepare('DELETE FROM vehicles WHERE driver_id = ?').run(req.user.id);
  if (result.changes > 0) {
    logSecurityEvent(req, {
      event: 'VEHICLE_DELETED',
      outcome: 'success',
      targetType: 'vehicle',
      targetId: existing ? existing.id : req.user.id,
      details: { deletedBy: 'driver', plate: existing ? existing.plate : null },
    });
  }
  res.redirect('/driver');
});

module.exports = router;
