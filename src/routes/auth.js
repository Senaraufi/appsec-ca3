const express = require('express');
const db = require('../db');
const { hashPassword, checkPassword } = require('../passwords');
const { requireLogin } = require('../middleware/auth');

const router = express.Router();

router.get('/register', (req, res) => {
  res.render('register', { error: null });
});

router.post('/register', (req, res) => {
  const { name, email, password, role } = req.body;
  if (!name || !email || !password || !['rider', 'driver'].includes(role)) {
    return res.status(400).render('register', { error: 'All fields are required.' });
  }
  const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
  if (existing) {
    return res.status(400).render('register', { error: 'An account with that email already exists.' });
  }
  const result = db
    .prepare('INSERT INTO users (name, email, password, role) VALUES (?, ?, ?, ?)')
    .run(name, email, hashPassword(password), role);
  req.session.user = { id: result.lastInsertRowid, name, email, role };
  res.redirect('/');
});

router.get('/login', (req, res) => {
  res.render('login', { error: null });
});

router.post('/login', (req, res) => {
  const { email, password } = req.body;
  const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
  if (!user) {
    return res.status(401).render('login', { error: 'No account found with that email.' });
  }
  if (!checkPassword(password, user.password)) {
    return res.status(401).render('login', { error: 'Incorrect password.' });
  }
  req.session.user = { id: user.id, name: user.name, email: user.email, role: user.role };
  res.redirect('/');
});

router.post('/logout', (req, res) => {
  req.session.destroy(() => res.redirect('/login'));
});

router.get('/account', requireLogin, (req, res) => {
  res.render('account', { error: null, success: null });
});

router.post('/account/password', requireLogin, (req, res) => {
  const { currentPassword, newPassword } = req.body;
  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.session.user.id);
  if (!checkPassword(currentPassword, user.password)) {
    return res.status(400).render('account', { error: 'Current password is incorrect.', success: null });
  }
  if (!newPassword) {
    return res.status(400).render('account', { error: 'New password is required.', success: null });
  }
  db.prepare('UPDATE users SET password = ? WHERE id = ?').run(hashPassword(newPassword), user.id);
  res.render('account', { error: null, success: 'Password updated.' });
});

module.exports = router;
