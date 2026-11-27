import bcrypt from 'bcrypt';

export const MIN_PASSWORD_LENGTH = 12;
export const MAX_PASSWORD_BYTES = 72;
export const MIN_BCRYPT_COST = 12;

/**
 * Resolves the bcrypt cost factor, enforcing a minimum of 12 rounds.
 */
export function getBcryptCost(configured = process.env.BCRYPT_SALT_ROUNDS) {
  const parsed = Number(configured);
  if (!Number.isInteger(parsed) || parsed < MIN_BCRYPT_COST) {
    return MIN_BCRYPT_COST;
  }
  return Math.min(parsed, 15);
}

/**
 * Validates plaintext password length and bcrypt's 72-byte UTF-8 boundary
 * before hashing or comparing.
 */
export function assertValidPasswordInput(password) {
  if (typeof password !== 'string') {
    const err = new Error('Password must be a string.');
    err.code = 'PASSWORD_INVALID_TYPE';
    throw err;
  }

  if (password.trim().length === 0) {
    const err = new Error('Password cannot be blank.');
    err.code = 'PASSWORD_BLANK';
    throw err;
  }

  if (password.length < MIN_PASSWORD_LENGTH) {
    const err = new Error(`Password must be at least ${MIN_PASSWORD_LENGTH} characters.`);
    err.code = 'PASSWORD_TOO_SHORT';
    throw err;
  }

  if (Buffer.byteLength(password, 'utf8') > MAX_PASSWORD_BYTES) {
    const err = new Error(`Password must not exceed ${MAX_PASSWORD_BYTES} bytes.`);
    err.code = 'PASSWORD_TOO_LONG';
    throw err;
  }
}

/**
 * Hashes a plaintext password using bcrypt (cost factor >= 12).
 */
export async function hashPassword(password, costOverride = undefined) {
  assertValidPasswordInput(password);
  const cost = getBcryptCost(costOverride);
  return bcrypt.hash(password, cost);
}

/**
 * Verifies a plaintext password against a stored bcrypt hash.
 * Enforces the 72-byte UTF-8 boundary to prevent silent bcrypt truncation.
 */
export async function verifyPassword(password, passwordHash) {
  if (typeof password !== 'string' || typeof passwordHash !== 'string') {
    return false;
  }

  if (Buffer.byteLength(password, 'utf8') > MAX_PASSWORD_BYTES) {
    return false;
  }

  return bcrypt.compare(password, passwordHash);
}
