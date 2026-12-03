const MIN_LENGTH = 12;
const MAX_LENGTH = 128;

const COMMON_PASSWORDS = new Set([
  '123456789012', '1234567890123', 'password1234', 'password12345', 'password123!', 'passwordpassword',
  'qwerty123456', 'qwertyuiop12', 'qwertyuiopas', '1q2w3e4r5t6y', 'abc123456789', 'iloveyou1234',
  'letmein12345', 'welcome12345', 'welcome2026!', 'admin1234567', 'administrator', 'changeme1234',
  'rideshare123', 'rideshare2026', 'football1234', 'monkey123456', 'sunshine1234', 'princess1234',
  'dragon123456', 'trustno1trustno1', 'aaaaaaaaaaaa', '111111111111', '000000000000', 'p@ssw0rd1234',
]);

// Base words that stay guessable when capitalised, letter-substituted or padded with digits and symbols.
const COMMON_WORDS = new Set([
  'password', 'passwordpassword', 'qwerty', 'qwertyuiop', 'iloveyou', 'letmein', 'welcome', 'admin',
  'administrator', 'changeme', 'rideshare', 'football', 'monkey', 'sunshine', 'princess', 'dragon', 'trustno',
]);
const SUBSTITUTIONS = { '@': 'a', 4: 'a', 3: 'e', 1: 'i', '!': 'i', 0: 'o', $: 's', 5: 's', 7: 't' };
const MIN_DISTINCT_CHARACTERS = 5;

function baseWord(lower) {
  return lower
    .replace(/[^a-z]+$/, '')
    .replace(/[@431!0$57]/g, (c) => SUBSTITUTIONS[c])
    .replace(/[^a-z]/g, '');
}

function validatePassword(password, { email = '', name = '' } = {}) {
  if (typeof password !== 'string' || password.length < MIN_LENGTH) {
    return `Password must be at least ${MIN_LENGTH} characters.`;
  }
  if (password.length > MAX_LENGTH) {
    return `Password must be at most ${MAX_LENGTH} characters.`;
  }
  const lower = password.toLowerCase();
  if (COMMON_PASSWORDS.has(lower) || COMMON_WORDS.has(baseWord(lower)) || new Set(lower).size < MIN_DISTINCT_CHARACTERS) {
    return 'That password is too common. Choose a different one.';
  }
  const personal = [email.split('@')[0], ...name.split(/\s+/)]
    .map((part) => part.toLowerCase())
    .filter((part) => part.length >= 3);
  if (personal.some((part) => lower.includes(part))) {
    return 'Password must not contain your name or email.';
  }
  return null;
}

module.exports = { validatePassword, MIN_LENGTH, MAX_LENGTH };
