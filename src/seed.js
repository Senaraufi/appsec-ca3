const db = require('./db');
const { hashPassword } = require('./passwords');

const users = [
  ['Ada Admin', 'admin@rideshare.local', 'Admin#Pass2026', 'admin'],
  ['Rita Rider', 'rider@rideshare.local', 'Rider#Pass2026', 'rider'],
  ['Ronan Rider', 'rider2@rideshare.local', 'Rider2#Pass2026', 'rider'],
  ['Dan Driver', 'driver@rideshare.local', 'Driver#Pass2026', 'driver'],
];

db.exec('DELETE FROM rides; DELETE FROM vehicles; DELETE FROM users;');
const insertUser = db.prepare('INSERT INTO users (name, email, password, role) VALUES (?, ?, ?, ?)');
const ids = {};
for (const [name, email, password, role] of users) {
  ids[email] = insertUser.run(name, email, hashPassword(password), role).lastInsertRowid;
}

db.prepare('INSERT INTO vehicles (driver_id, make, model, plate, colour) VALUES (?, ?, ?, ?, ?)').run(
  ids['driver@rideshare.local'], 'Toyota', 'Corolla', '241-D-12345', 'Silver'
);

const insertRide = db.prepare('INSERT INTO rides (rider_id, driver_id, pickup, dropoff, notes, fare, status) VALUES (?, ?, ?, ?, ?, ?, ?)');
insertRide.run(ids['rider@rideshare.local'], null, 'TU Dublin Grangegorman', 'Heuston Station', 'Two bags', 12.5, 'requested');
insertRide.run(ids['rider@rideshare.local'], ids['driver@rideshare.local'], 'Phibsborough', 'Temple Bar', null, 9.8, 'completed');
insertRide.run(ids['rider2@rideshare.local'], null, 'Dublin Airport', 'Smithfield', 'Flight lands 18:40', 31.2, 'requested');

console.log('Seeded synthetic users:');
for (const [, email, password, role] of users) console.log(`  ${role.padEnd(6)} ${email} / ${password}`);
