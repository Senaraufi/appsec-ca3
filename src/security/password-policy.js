const MIN_LENGTH = 12;
const MAX_LENGTH = 128;

const COMMON_PASSWORDS = new Set([
  '123456789012', '1234567890123', 'password1234', 'password12345', 'password123!', 'passwordpassword',
  'qwerty123456', 'qwertyuiop12', 'qwertyuiopas', '1q2w3e4r5t6y', 'abc123456789', 'iloveyou1234',
  'letmein12345', 'welcome12345', 'welcome2026!', 'admin1234567', 'administrator', 'changeme1234',
  'rideshare123', 'rideshare2026', 'football1234', 'monkey123456', 'sunshine1234', 'princess1234',
  'dragon123456', 'trustno1trustno1', 'aaaaaaaaaaaa', '111111111111', '000000000000', 'p@ssw0rd1234',
]);

function validatePassword(password, { email = '', name = '' } = {}) {
  if (typeof password !== 'string' || password.length < MIN_LENGTH) {
    return `Password must be at least ${MIN_LENGTH} characters.`;
  }
  if (password.length > MAX_LENGTH) {
    return `Password must be at most ${MAX_LENGTH} characters.`;
  }
  const lower = password.toLowerCase();
  if (COMMON_PASSWORDS.has(lower)) {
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
