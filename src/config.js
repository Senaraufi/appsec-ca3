require('dotenv').config({ quiet: true });

const sessionSecret = process.env.SESSION_SECRET || '';
if (sessionSecret.length < 32 || sessionSecret.startsWith('change-me')) {
  throw new Error(
    'SESSION_SECRET must be set to a random value of at least 32 characters. ' +
      'Copy .env.example to .env and generate one with: ' +
      `node -e "console.log(require('crypto').randomBytes(48).toString('hex'))"`
  );
}

const minutes = (value, fallback) => (Number(value) > 0 ? Number(value) : fallback) * 60 * 1000;

module.exports = {
  port: Number(process.env.PORT) || 3000,
  sessionSecret,
  cookieSecure: process.env.COOKIE_SECURE === 'true',
  sessionIdleTimeoutMs: minutes(process.env.SESSION_IDLE_MINUTES, 15),
  sessionAbsoluteTimeoutMs: minutes(process.env.SESSION_ABSOLUTE_MINUTES, 8 * 60),
  mfaIssuer: 'RideShare CA3',
  // Optional, e.g. https://rideshare.example. If unset, the origin is taken from the request's Host header.
  appOrigin: process.env.APP_ORIGIN || null,
};
