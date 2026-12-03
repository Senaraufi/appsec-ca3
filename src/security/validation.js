const { logSecurityEvent } = require('./logger');

const BODY_LIMIT = '16kb';
const PARAMETER_LIMIT = 20;

// Standard CSRF token field names permitted alongside route-specific fields so SEC-04 integrates cleanly.
const CSRF_FIELD_NAMES = new Set(['_csrf', 'csrfToken', 'csrf_token']);

// Rejects ASCII controls, Unicode line/paragraph separators (U+2028/U+2029), and invisible/BiDi format chars (\p{Cf}).
const SINGLE_LINE_CONTROL_CHARS = /[\p{Cc}\p{Cf}\u2028\u2029]/u;
const MULTILINE_CONTROL_CHARS = /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x9F\p{Cf}\u2028\u2029]/u;
const HAS_ALPHANUMERIC = /[\p{L}\p{N}]/u;
const VEHICLE_TEXT_PATTERN = /^(?=.*[\p{L}\p{N}])[\p{L}\p{N} .'-]+$/u;
const PLATE_PATTERN = /^[A-Z0-9][A-Z0-9 -]{1,14}$/;
const COLOUR_PATTERN = /^[\p{L} -]{2,30}$/u;
const PERSON_NAME_PATTERN = /^(?=.*\p{L})[\p{L}\p{M} .'-]{2,80}$/u;
const EMAIL_PATTERN =
  /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;
const POSITIVE_ID_PATTERN = /^[1-9]\d{0,14}$/;

const ALLOWED_PUBLIC_ROLES = ['rider', 'driver'];
const ALLOWED_ALL_ROLES = ['rider', 'driver', 'admin'];

function normaliseSingleLine(raw) {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.normalize('NFC').trim();
  if (SINGLE_LINE_CONTROL_CHARS.test(trimmed)) return null;
  return trimmed;
}

function normaliseMultiLine(raw) {
  if (typeof raw !== 'string') return null;
  const normalised = raw.replace(/\r\n?/g, '\n').normalize('NFC').trim();
  if (MULTILINE_CONTROL_CHARS.test(normalised)) return null;
  return normalised;
}

function hasPollutedParameters(record) {
  if (!record || typeof record !== 'object' || Array.isArray(record)) return true;
  for (const [key, value] of Object.entries(record)) {
    if (!key || key.length > 64 || SINGLE_LINE_CONTROL_CHARS.test(key)) return true;
    if (typeof value !== 'string') return true;
  }
  return false;
}

// Rejects HTTP Parameter Pollution (arrays from repeated keys) in query strings and URL-encoded bodies.
function rejectParameterPollution(req, res, next) {
  if (req.body === undefined) req.body = {};
  if (hasPollutedParameters(req.query) || hasPollutedParameters(req.body)) {
    logSecurityEvent(req, {
      event: 'INPUT_PARAMETER_POLLUTION',
      outcome: 'rejected',
      details: { queryKeys: Object.keys(req.query || {}), bodyKeys: Object.keys(req.body || {}) },
    });
    return res.status(400).render('error', { message: 'Malformed or duplicated request parameters.' });
  }
  next();
}

// Enforces an allowlist of expected body fields per endpoint (mass-assignment / parameter-tampering protection).
function allowBodyFields(allowedFields) {
  const allowed = new Set(allowedFields);
  return (req, res, next) => {
    const body = req.body || {};
    for (const [key, value] of Object.entries(body)) {
      if (CSRF_FIELD_NAMES.has(key)) {
        if (typeof value !== 'string' || value.length > 256 || SINGLE_LINE_CONTROL_CHARS.test(value)) {
          return res.status(400).render('error', { message: 'Invalid security token format.' });
        }
        continue;
      }
      if (!allowed.has(key)) {
        logSecurityEvent(req, {
          event: 'INPUT_UNEXPECTED_FIELD',
          outcome: 'rejected',
          details: { unexpectedField: key },
        });
        return res.status(400).render('error', { message: 'Unexpected request parameters.' });
      }
    }
    next();
  };
}

// Express router.param('id', ...) handler: accepts strictly positive safe integers only.
function validateIdParam(req, res, next, rawValue) {
  if (typeof rawValue !== 'string' || !POSITIVE_ID_PATTERN.test(rawValue)) {
    return res.status(400).render('error', { message: 'Invalid identifier.' });
  }
  const parsed = Number(rawValue);
  if (!Number.isSafeInteger(parsed) || parsed < 1) {
    return res.status(400).render('error', { message: 'Invalid identifier.' });
  }
  req.params.id = String(parsed);
  req.validatedId = parsed;
  next();
}

function validateRideInput(body = {}) {
  const pickup = normaliseSingleLine(body.pickup);
  const dropoff = normaliseSingleLine(body.dropoff);
  const rawNotes = body.notes === undefined ? '' : body.notes;
  const notes = normaliseMultiLine(rawNotes);

  if (!pickup || !dropoff) {
    return { error: 'Enter valid pickup and drop-off locations (2–120 characters).' };
  }
  if (pickup.length < 2 || pickup.length > 120 || !HAS_ALPHANUMERIC.test(pickup)) {
    return { error: 'Pickup location must be between 2 and 120 characters.' };
  }
  if (dropoff.length < 2 || dropoff.length > 120 || !HAS_ALPHANUMERIC.test(dropoff)) {
    return { error: 'Drop-off location must be between 2 and 120 characters.' };
  }
  if (notes === null || notes.length > 500) {
    return { error: 'Notes must be 500 characters or fewer and contain no control characters.' };
  }

  return {
    value: {
      pickup,
      dropoff,
      notes: notes.length > 0 ? notes : null,
    },
  };
}

function validateVehicleInput(body = {}) {
  const make = normaliseSingleLine(body.make);
  const model = normaliseSingleLine(body.model);
  const rawPlate = normaliseSingleLine(body.plate);
  const rawColour = body.colour === undefined ? '' : normaliseSingleLine(body.colour);

  if (!make || make.length < 2 || make.length > 50 || !VEHICLE_TEXT_PATTERN.test(make)) {
    return { error: 'Make must be 2–50 characters (letters, numbers, spaces or hyphens).' };
  }
  if (!model || model.length < 1 || model.length > 50 || !VEHICLE_TEXT_PATTERN.test(model)) {
    return { error: 'Model must be 1–50 characters (letters, numbers, spaces or hyphens).' };
  }
  const plate = rawPlate ? rawPlate.toUpperCase() : '';
  if (!plate || plate.length < 2 || plate.length > 15 || !PLATE_PATTERN.test(plate)) {
    return { error: 'Plate must be 2–15 characters using letters, digits, spaces or hyphens.' };
  }
  if (rawColour === null || (rawColour.length > 0 && !COLOUR_PATTERN.test(rawColour))) {
    return { error: 'Colour must be 2–30 letters if provided.' };
  }

  return {
    value: {
      make,
      model,
      plate,
      colour: rawColour.length > 0 ? rawColour : null,
    },
  };
}

function validateRegistrationInput(body = {}) {
  const name = normaliseSingleLine(body.name);
  const rawEmail = normaliseSingleLine(body.email);
  const email = rawEmail ? rawEmail.toLowerCase() : '';
  const { password, role } = body;

  if (
    !name ||
    !PERSON_NAME_PATTERN.test(name) ||
    !email ||
    email.length > 254 ||
    !EMAIL_PATTERN.test(email) ||
    typeof password !== 'string' ||
    !ALLOWED_PUBLIC_ROLES.includes(role)
  ) {
    return { error: 'Enter a valid name (2–80 letters), email address and role.' };
  }

  return { value: { name, email, password, role } };
}

function validateLoginInput(body = {}) {
  if (typeof body.email !== 'string' || typeof body.password !== 'string') {
    return { error: 'Email and password are required.' };
  }
  const email = normaliseSingleLine(body.email);
  const password = body.password;
  if (!email || email.length > 254 || password.length === 0 || password.length > 1024 || /\x00/.test(password)) {
    return { error: 'Enter a valid email and password.' };
  }
  return { value: { email: email.toLowerCase(), password } };
}

function validateRoleInput(body = {}) {
  const role = normaliseSingleLine(body.role);
  if (!role || !ALLOWED_ALL_ROLES.includes(role)) {
    return { error: 'Invalid role.' };
  }
  return { value: { role } };
}

function validateMfaCodeInput(rawCode) {
  const code = normaliseSingleLine(rawCode);
  if (!code || code.length > 20) {
    return { error: 'Enter a valid 6-digit authentication code.' };
  }
  return { value: code };
}

module.exports = {
  BODY_LIMIT,
  PARAMETER_LIMIT,
  rejectParameterPollution,
  allowBodyFields,
  validateIdParam,
  validateRideInput,
  validateVehicleInput,
  validateRegistrationInput,
  validateLoginInput,
  validateRoleInput,
  validateMfaCodeInput,
};
