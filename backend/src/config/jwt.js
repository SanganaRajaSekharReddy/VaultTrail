import crypto from 'node:crypto';
import jwt from 'jsonwebtoken';

const JWT_ALGORITHM = 'HS256';
const JWT_ISSUER = 'vaulttrail-api';
const JWT_AUDIENCE = 'vaulttrail-client';
const MIN_SECRET_LENGTH = 32;

let ephemeralDevSecret = null;

/**
 * Resolves the JWT signing secret securely without hardcoding static keys.
 * Production strictly requires JWT_SECRET (>= 32 chars) in environment variables.
 * Development/test falls back to a process-scoped cryptographically random key.
 */
export function getJwtSecret() {
  const envSecret = process.env.JWT_SECRET;

  if (typeof envSecret === 'string' && envSecret.trim().length > 0) {
    const trimmed = envSecret.trim();
    if (trimmed.length < MIN_SECRET_LENGTH) {
      const err = new Error('JWT_SECRET must be at least 32 characters.');
      err.code = 'JWT_CONFIG_INVALID';
      throw err;
    }
    return trimmed;
  }

  if (process.env.NODE_ENV === 'production') {
    const err = new Error('JWT_SECRET must be configured in production.');
    err.code = 'JWT_CONFIG_INVALID';
    throw err;
  }

  if (!ephemeralDevSecret) {
    ephemeralDevSecret = crypto.randomBytes(64).toString('hex');
    if (process.env.NODE_ENV !== 'test') {
      console.warn(
        '[VaultTrail Auth] JWT_SECRET not configured in backend/.env; using an ephemeral process secret for development.'
      );
    }
  }

  return ephemeralDevSecret;
}

/**
 * Parses JWT_EXPIRES_IN (e.g. '15m', '1h', '900') into milliseconds for cookie maxAge.
 */
export function parseExpiresInMs(expiresIn = process.env.JWT_EXPIRES_IN || '15m') {
  if (typeof expiresIn === 'number' && Number.isFinite(expiresIn) && expiresIn > 0) {
    return expiresIn * 1000;
  }

  const raw = String(expiresIn || '15m').trim();
  const match = raw.match(/^(\d+)(s|m|h|d)?$/i);
  if (!match) {
    return 15 * 60 * 1000;
  }

  const amount = Number(match[1]);
  const unit = (match[2] || 's').toLowerCase();
  const multipliers = {
    s: 1000,
    m: 60 * 1000,
    h: 60 * 60 * 1000,
    d: 24 * 60 * 60 * 1000,
  };

  return amount * multipliers[unit];
}

export function getJwtExpiresIn() {
  return process.env.JWT_EXPIRES_IN || '15m';
}

/**
 * Signs a short-lived HS256 JWT bound to a server-side session ID.
 */
export function signAccessToken({ userId, role, sessionId }, secretOverride = null) {
  const secret = secretOverride || getJwtSecret();
  const expiresIn = getJwtExpiresIn();

  return jwt.sign(
    {
      sub: userId,
      role,
      sid: sessionId,
    },
    secret,
    {
      algorithm: JWT_ALGORITHM,
      expiresIn,
      issuer: JWT_ISSUER,
      audience: JWT_AUDIENCE,
      jwtid: sessionId,
    }
  );
}

/**
 * Verifies a JWT with explicit HS256 algorithm, issuer, and audience validation.
 */
export function verifyAccessToken(token, secretOverride = null) {
  const secret = secretOverride || getJwtSecret();

  return jwt.verify(token, secret, {
    algorithms: [JWT_ALGORITHM],
    issuer: JWT_ISSUER,
    audience: JWT_AUDIENCE,
  });
}
