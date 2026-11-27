import crypto from 'node:crypto';
import { verifyAccessToken } from '../config/jwt.js';
import { findActiveSessionById } from '../repositories/session.repository.js';
import { findPublicUserById } from '../repositories/user.repository.js';
import { ACCESS_TOKEN_COOKIE, clearAuthCookies, CSRF_TOKEN_COOKIE } from '../utils/cookies.js';

function extractAccessToken(req) {
  const cookieToken = req.cookies?.[ACCESS_TOKEN_COOKIE];
  if (typeof cookieToken === 'string' && cookieToken.trim().length > 0) {
    return { token: cookieToken.trim(), source: 'cookie' };
  }

  const authHeader = req.get('authorization');
  if (typeof authHeader === 'string' && authHeader.startsWith('Bearer ')) {
    const bearer = authHeader.slice('Bearer '.length).trim();
    if (bearer.length > 0) {
      return { token: bearer, source: 'bearer' };
    }
  }

  return { token: null, source: null };
}

const MIN_CSRF_TOKEN_LENGTH = 32;

function constantTimeEquals(a, b) {
  if (
    typeof a !== 'string' ||
    typeof b !== 'string' ||
    a.length < MIN_CSRF_TOKEN_LENGTH ||
    b.length < MIN_CSRF_TOKEN_LENGTH
  ) {
    return false;
  }

  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) {
    return false;
  }

  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Prevents browsers and intermediary proxies from caching sensitive auth/RBAC responses.
 */
export function noStoreCache(_req, res, next) {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Pragma', 'no-cache');
  return next();
}

/**
 * Verifies JWT signature/algorithm/expiration, server-side session status,
 * and active user status before granting access to protected routes.
 */
export function createAuthenticateMiddleware({
  verifyTokenFn = verifyAccessToken,
  findSessionFn = findActiveSessionById,
  findUserFn = findPublicUserById,
} = {}) {
  return async function authenticate(req, res, next) {
    const { token, source } = extractAccessToken(req);
    if (!token) {
      return res.status(401).json({
        status: 'error',
        message: 'Authentication required.',
      });
    }

    try {
      const payload = verifyTokenFn(token);
      if (!payload?.sub || !payload?.sid) {
        if (source === 'cookie') clearAuthCookies(res);
        return res.status(401).json({
          status: 'error',
          message: 'Invalid or expired session.',
        });
      }

      const session = await findSessionFn(payload.sid);
      if (!session || session.userId !== payload.sub) {
        if (source === 'cookie') clearAuthCookies(res);
        return res.status(401).json({
          status: 'error',
          message: 'Session has expired or been invalidated.',
        });
      }

      const user = await findUserFn(payload.sub);
      if (!user || !user.isActive || (payload.role && payload.role !== user.role)) {
        if (source === 'cookie') clearAuthCookies(res);
        return res.status(401).json({
          status: 'error',
          message: 'Authentication required.',
        });
      }

      req.auth = {
        userId: user.id,
        role: user.role,
        sessionId: session.id,
        expiresAt: session.expiresAt,
      };
      req.user = user;

      return next();
    } catch {
      if (source === 'cookie') clearAuthCookies(res);
      return res.status(401).json({
        status: 'error',
        message: 'Invalid or expired session.',
      });
    }
  };
}

/**
 * Enforces Double-Submit Cookie CSRF protection on state-changing requests.
 */
export function requireCsrf(req, res, next) {
  const method = req.method?.toUpperCase();
  if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') {
    return next();
  }

  const cookieToken = req.cookies?.[CSRF_TOKEN_COOKIE];
  const headerToken = req.get('x-csrf-token');

  if (!constantTimeEquals(cookieToken, headerToken)) {
    return res.status(403).json({
      status: 'error',
      message: 'Invalid or missing CSRF token.',
    });
  }

  return next();
}
