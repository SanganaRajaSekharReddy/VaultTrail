import crypto from 'node:crypto';

export const ACCESS_TOKEN_COOKIE = 'vaulttrail_access_token';
export const CSRF_TOKEN_COOKIE = 'vaulttrail_csrf_token';

export function isSecureCookieEnv() {
  return process.env.NODE_ENV === 'production' || process.env.COOKIE_SECURE === 'true';
}

export function generateCsrfToken() {
  return crypto.randomBytes(32).toString('hex');
}

export function buildAccessCookieOptions(maxAgeMs) {
  return {
    httpOnly: true,
    sameSite: 'strict',
    secure: isSecureCookieEnv(),
    path: '/',
    ...(typeof maxAgeMs === 'number' ? { maxAge: maxAgeMs } : {}),
  };
}

export function buildCsrfCookieOptions(maxAgeMs) {
  return {
    httpOnly: false,
    sameSite: 'strict',
    secure: isSecureCookieEnv(),
    path: '/',
    ...(typeof maxAgeMs === 'number' ? { maxAge: maxAgeMs } : {}),
  };
}

export function setAuthCookies(res, { token, csrfToken, maxAgeMs }) {
  res.cookie(ACCESS_TOKEN_COOKIE, token, buildAccessCookieOptions(maxAgeMs));
  res.cookie(CSRF_TOKEN_COOKIE, csrfToken, buildCsrfCookieOptions(maxAgeMs));
}

export function clearAuthCookies(res) {
  res.clearCookie(ACCESS_TOKEN_COOKIE, buildAccessCookieOptions());
  res.clearCookie(CSRF_TOKEN_COOKIE, buildCsrfCookieOptions());
}
