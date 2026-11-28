const path = require('path');
const express = require('express');
const session = require('express-session');

const authRoutes = require('./routes/auth');
const rideRoutes = require('./routes/rides');
const driverRoutes = require('./routes/driver');
const adminRoutes = require('./routes/admin');

const app = express();

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, '..', 'views'));

app.use(express.urlencoded({ extended: false }));
app.use(express.static(path.join(__dirname, '..', 'public')));

app.use(
  session({
    secret: 'rideshare-secret',
    resave: false,
    saveUninitialized: false,
  })
);

app.use((req, res, next) => {
  res.locals.currentUser = req.session.user || null;
  next();
});

app.get('/', (req, res) => {
  const user = req.session.user;
  if (!user) return res.redirect('/login');
  if (user.role === 'admin') return res.redirect('/admin');
  if (user.role === 'driver') return res.redirect('/driver');
  res.redirect('/rides');
});

app.use(authRoutes);
app.use('/rides', rideRoutes);
app.use('/driver', driverRoutes);
app.use('/admin', adminRoutes);

app.use((req, res) => {
  res.status(404).render('error', { message: 'Page not found.' });
});

app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).send(`<pre>${err.stack}</pre>`);
});

module.exports = app;
