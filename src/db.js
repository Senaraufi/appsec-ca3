const fs = require('fs');
const path = require('path');
const Database = require('better-sqlite3');

const dbPath = process.env.DB_PATH || path.join(__dirname, '..', 'data', 'rideshare.db');
fs.mkdirSync(path.dirname(dbPath), { recursive: true });

const db = new Database(dbPath);
db.pragma('foreign_keys = ON');

db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  email TEXT UNIQUE NOT NULL,
  password TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('rider', 'driver', 'admin')),
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS vehicles (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  driver_id INTEGER UNIQUE NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  make TEXT NOT NULL,
  model TEXT NOT NULL,
  plate TEXT NOT NULL,
  colour TEXT
);

CREATE TABLE IF NOT EXISTS rides (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  rider_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  driver_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
  pickup TEXT NOT NULL,
  dropoff TEXT NOT NULL,
  notes TEXT,
  fare REAL NOT NULL,
  status TEXT NOT NULL DEFAULT 'requested'
    CHECK (status IN ('requested', 'accepted', 'completed', 'cancelled')),
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS security_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at TEXT NOT NULL,
  event_type TEXT NOT NULL,
  actor_id INTEGER,
  actor_role TEXT,
  ip TEXT,
  method TEXT,
  path TEXT,
  target_type TEXT,
  target_id TEXT,
  outcome TEXT NOT NULL,
  details TEXT,
  prev_hash TEXT NOT NULL,
  entry_hash TEXT NOT NULL
);
`);

function addColumnIfMissing(table, column, definition) {
  const columns = db.prepare(`PRAGMA table_info(${table})`).all().map((c) => c.name);
  if (!columns.includes(column)) db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition}`);
}

addColumnIfMissing('users', 'failed_logins', 'INTEGER NOT NULL DEFAULT 0');
addColumnIfMissing('users', 'locked_until', 'INTEGER');
addColumnIfMissing('users', 'mfa_secret', 'TEXT');
addColumnIfMissing('users', 'mfa_enabled', 'INTEGER NOT NULL DEFAULT 0');
addColumnIfMissing('users', 'session_version', 'INTEGER NOT NULL DEFAULT 0');
addColumnIfMissing('users', 'failed_mfa', 'INTEGER NOT NULL DEFAULT 0');
addColumnIfMissing('users', 'mfa_locked_until', 'INTEGER');
addColumnIfMissing('users', 'mfa_last_step', 'INTEGER');

db.exec('CREATE TABLE IF NOT EXISTS destroyed_sessions (sid TEXT PRIMARY KEY, destroyed_at INTEGER NOT NULL)');

module.exports = db;
