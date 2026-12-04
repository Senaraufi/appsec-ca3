const fs = require('fs');
const db = require('./db');
const { hashPassword } = require('./passwords');

const users = [
  ['Ada Admin', 'admin@rideshare.local', 'Harbour-Lamp-2026', 'admin'],
  ['Rita Rider', 'rider@rideshare.local', 'Copper-Kettle-2026', 'rider'],
  ['Ronan Rider', 'rider2@rideshare.local', 'Velvet-River-2026', 'rider'],
  ['Dan Driver', 'driver@rideshare.local', 'Granite-Fox-2026', 'driver'],
];

async function seed() {
  db.exec('DELETE FROM rides; DELETE FROM vehicles; DELETE FROM users;');
  const hasSessions = db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'sessions'").get();
  if (hasSessions) db.exec('DELETE FROM sessions');
  const hasDestroyed = db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'destroyed_sessions'").get();
  if (hasDestroyed) db.exec('DELETE FROM destroyed_sessions');
  const hasSecurityEvents = db
    .prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'security_events'")
    .get();
  if (hasSecurityEvents) db.exec('DELETE FROM security_events');
  if (db.name && fs.existsSync(`${db.name}.seal`)) fs.unlinkSync(`${db.name}.seal`);

  const insertUser = db.prepare('INSERT INTO users (name, email, password, role) VALUES (?, ?, ?, ?)');
  const ids = {};
  for (const [name, email, password, role] of users) {
    ids[email] = insertUser.run(name, email, await hashPassword(password), role).lastInsertRowid;
  }

  db.prepare('INSERT INTO vehicles (driver_id, make, model, plate, colour) VALUES (?, ?, ?, ?, ?)').run(
    ids['driver@rideshare.local'], 'Toyota', 'Corolla', '241-D-12345', 'Silver'
  );

  const insertRide = db.prepare(
    'INSERT INTO rides (rider_id, driver_id, pickup, dropoff, notes, fare, status) VALUES (?, ?, ?, ?, ?, ?, ?)'
  );
  insertRide.run(ids['rider@rideshare.local'], null, 'TU Dublin Grangegorman', 'Heuston Station', 'Two bags', 12.5, 'requested');
  insertRide.run(ids['rider@rideshare.local'], ids['driver@rideshare.local'], 'Phibsborough', 'Temple Bar', null, 9.8, 'completed');
  insertRide.run(ids['rider2@rideshare.local'], null, 'Dublin Airport', 'Smithfield', 'Flight lands 18:40', 31.2, 'requested');

  console.log('Seeded synthetic users:');
  for (const [, email, password, role] of users) console.log(`  ${role.padEnd(6)} ${email} / ${password}`);
  console.log('The admin must enrol in MFA with an authenticator app on first login.');
}

seed();
