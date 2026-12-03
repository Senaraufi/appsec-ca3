// SEC-03: central authorisation policy for rides.
// Every ride route asks this module whether the current user may act on a ride, instead of each
// route writing its own check. Routes still keep the ownership/status conditions in their SQL
// WHERE clauses as a second layer, so a bug in one layer alone does not open access.
const db = require('../db');
const { logSecurityEvent } = require('./logger');

//Admin rights only once MFA is enrolled (SEC-01: MFA mandatory for admins)
const isAdmin = (user) => user.role === 'admin' && Boolean(user.mfa_enabled);
const isRiderOwner = (user, ride) => user.role === 'rider' && ride.rider_id === user.id;
const isAssignedDriver = (user, ride) => user.role === 'driver' && ride.driver_id === user.id;

const RIDE_RULES = {
  // Drivers may see open requests (they need pickup/drop-off to decide whether to accept)
  // and rides assigned to them. Nobody else's history.
  view: (user, ride) =>
    isAdmin(user) ||
    isRiderOwner(user, ride) ||
    isAssignedDriver(user, ride) ||
    (user.role === 'driver' && ride.status === 'requested'),
  edit: (user, ride) => isRiderOwner(user, ride) && ride.status === 'requested',
  cancel: (user, ride) => isRiderOwner(user, ride) && ['requested', 'accepted'].includes(ride.status),
  delete: (user, ride) =>
    isAdmin(user) || (isRiderOwner(user, ride) && ['requested', 'cancelled'].includes(ride.status)),
  accept: (user, ride) => user.role === 'driver' && ride.status === 'requested',
  complete: (user, ride) => isAssignedDriver(user, ride) && ride.status === 'accepted',
};

function canRide(user, action, ride) {
  const rule = RIDE_RULES[action];
  if (!rule) throw new Error(`Unknown ride action: ${action}`); // fail closed on typos
  return Boolean(user && ride && rule(user, ride));
}

// The actions the current user may take on a ride, for the view to show the right buttons.
function rideActionsFor(user, ride) {
  return Object.fromEntries(Object.keys(RIDE_RULES).map((action) => [action, canRide(user, action, ride)]));
}

function findRide(id) {
  return db.prepare('SELECT * FROM rides WHERE id = ?').get(id);
}

// Denied and missing rides get the same 404, so users cannot probe which ride IDs exist.
// One place to change the response (or add SEC-06 security logging) for every denial.
function denyRide(req, res, action = null, ride = null) {
  if (ride) {
    logSecurityEvent(req, {
      event: 'AUTH_ACCESS_DENIED',
      outcome: 'denied',
      targetType: 'ride',
      targetId: ride.id,
      details: { action, rideStatus: ride.status },
    });
  }
  return res.status(404).render('error', { message: 'Ride not found.' });
}

// Middleware: loads the ride and stops the request unless the user may perform `action` on it.
function authoriseRide(action) {
  return (req, res, next) => {
    const ride = findRide(req.params.id);
    if (!canRide(req.user, action, ride)) return denyRide(req, res, action, ride);
    req.ride = ride;
    next();
  };
}

// Data minimisation: a driver looking at an open request sees only the rider's first name.
// Full name is shown to the rider, the assigned driver and admins.
function riderNameFor(user, ride, fullName) {
  if (isAdmin(user) || isRiderOwner(user, ride) || isAssignedDriver(user, ride)) return fullName;
  return String(fullName || '').split(/\s+/)[0];
}

module.exports = { canRide, rideActionsFor, authoriseRide, denyRide, riderNameFor, RIDE_RULES };
