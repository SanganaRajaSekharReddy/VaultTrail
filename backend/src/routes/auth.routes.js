import crypto from 'node:crypto';
import express, { Router } from 'express';
import { getJwtExpiresIn, parseExpiresInMs, signAccessToken, verifyAccessToken } from '../config/jwt.js';
import { getPermissionsForRole } from '../config/rbac.js';
import {
  createAuthenticateMiddleware,
  noStoreCache,
  requireCsrf,
} from '../middleware/auth.middleware.js';
import { createRateLimiter } from '../middleware/rateLimit.js';
import {
  createSession,
  findActiveSessionById,
  revokeSessionById,
} from '../repositories/session.repository.js';
import {
  createEmployeeUser,
  findPublicUserById,
  findUserAuthByEmail,
  recordFailedLoginAttempt,
  resetLoginFailuresAndMarkLogin,
} from '../repositories/user.repository.js';
import {
  buildCsrfCookieOptions,
  clearAuthCookies,
  CSRF_TOKEN_COOKIE,
  generateCsrfToken,
  setAuthCookies,
} from '../utils/cookies.js';
import { hashPassword, verifyPassword } from '../utils/password.js';
import { loginSchema, normalizeEmail, registerSchema } from '../validators/auth.validator.js';

let dummyBcryptHashPromise = null;

function getDummyBcryptHash() {
  if (!dummyBcryptHashPromise) {
    dummyBcryptHashPromise = hashPassword(crypto.randomBytes(24).toString('hex'));
  }
  return dummyBcryptHashPromise;
}

/**
 * Creates authentication routes for registration, login, session verification,
 * CSRF token issuance, and server-side logout invalidation.
 */
export function createAuthRouter({
  createUser = createEmployeeUser,
  hashPasswordFn = hashPassword,
  verifyPasswordFn = verifyPassword,
  findUserByEmailFn = findUserAuthByEmail,
  findUserByIdFn = findPublicUserById,
  recordFailedLoginFn = recordFailedLoginAttempt,
  resetLoginFailuresFn = resetLoginFailuresAndMarkLogin,
  createSessionFn = createSession,
  findSessionFn = findActiveSessionById,
  revokeSessionFn = revokeSessionById,
  signTokenFn = signAccessToken,
  verifyTokenFn = verifyAccessToken,
  registerRateLimiter = null,
  loginRateLimiter = null,
  recordAuditFn = async () => null,
} = {}) {
  const router = Router();

  const regLimiter =
    registerRateLimiter ||
    createRateLimiter({
      windowMs: Number(process.env.AUTH_RATE_LIMIT_WINDOW_MS) || 15 * 60 * 1000,
      maxRequests: Number(process.env.REGISTER_RATE_LIMIT_MAX) || 10,
      message: 'Too many registration attempts. Please try again later.',
    });

  const authLimiter =
    loginRateLimiter ||
    createRateLimiter({
      windowMs: Number(process.env.AUTH_RATE_LIMIT_WINDOW_MS) || 15 * 60 * 1000,
      maxRequests: Number(process.env.LOGIN_RATE_LIMIT_MAX) || 15,
      message: 'Too many login attempts. Please try again later.',
    });

  const authenticate = createAuthenticateMiddleware({
    verifyTokenFn,
    findSessionFn,
    findUserFn: findUserByIdFn,
  });

  // Strict 16kb JSON body cap and no-store cache headers on authentication routes
  router.use(noStoreCache);
  router.use(express.json({ limit: '16kb' }));

  // Issues or echoes a Double-Submit CSRF token cookie for browser clients
  router.get('/csrf', (req, res) => {
    const existing = req.cookies?.[CSRF_TOKEN_COOKIE];
    const csrfToken =
      typeof existing === 'string' && existing.length >= 32 ? existing : generateCsrfToken();
    const maxAgeMs = parseExpiresInMs(getJwtExpiresIn());

    res.cookie(CSRF_TOKEN_COOKIE, csrfToken, buildCsrfCookieOptions(maxAgeMs));
    return res.status(200).json({ status: 'ok', csrfToken });
  });

  router.post('/register', regLimiter, async (req, res, next) => {
    try {
      const parsed = registerSchema.safeParse(req.body);
      if (!parsed.success) {
        const hasDisallowedKey = parsed.error.issues.some(
          (issue) => issue.code === 'unrecognized_keys'
        );

        return res.status(400).json({
          status: 'error',
          message: hasDisallowedKey
            ? 'Invalid registration payload.'
            : 'Please check your registration details and try again.',
          errors: parsed.error.issues.map((issue) => ({
            field: issue.path.length > 0 ? issue.path.join('.') : 'payload',
            message:
              issue.code === 'unrecognized_keys'
                ? 'Unsupported field provided.'
                : issue.message,
          })),
        });
      }

      const normalizedEmail = normalizeEmail(parsed.data.email);
      const passwordHash = await hashPasswordFn(parsed.data.password);

      const user = await createUser({
        fullName: parsed.data.fullName,
        email: normalizedEmail,
        passwordHash,
      });

      await recordAuditFn({
        actorId: user.id,
        actorRole: user.role,
        action: 'USER_REGISTERED',
        resourceType: 'user',
        resourceId: user.id,
        status: 'SUCCESS',
        ipAddress: req.ip || null,
        userAgent: typeof req.get('user-agent') === 'string' ? req.get('user-agent').slice(0, 512) : null,
      });

      return res.status(201).json({
        status: 'ok',
        message: 'Account registered successfully.',
        user,
      });
    } catch (err) {
      if (err?.code === '23505') {
        return res.status(409).json({
          status: 'error',
          message: 'Unable to complete registration with the provided details.',
        });
      }

      return next(err);
    }
  });

  router.post('/login', authLimiter, async (req, res, next) => {
    try {
      const parsed = loginSchema.safeParse(req.body);
      if (!parsed.success) {
        return res.status(400).json({
          status: 'error',
          message: 'Please provide a valid email address and password.',
        });
      }

      const normalizedEmail = normalizeEmail(parsed.data.email);
      const user = await findUserByEmailFn(normalizedEmail);

      if (!user) {
        // Perform constant-time mitigation work before responding
        const dummyHash = await getDummyBcryptHash();
        await verifyPasswordFn(parsed.data.password, dummyHash);
        await recordAuditFn({
          actorId: null,
          actorRole: 'Anonymous',
          action: 'LOGIN_FAILED',
          resourceType: 'auth_session',
          status: 'FAILURE',
          ipAddress: req.ip || null,
          metadata: { reason: 'invalid_credentials' },
        });
        return res.status(401).json({
          status: 'error',
          message: 'Invalid email or password.',
        });
      }

      if (!user.isActive) {
        await recordAuditFn({
          actorId: user.id,
          actorRole: user.role,
          action: 'LOGIN_FAILED',
          resourceType: 'user',
          resourceId: user.id,
          status: 'DENIED',
          ipAddress: req.ip || null,
          metadata: { reason: 'inactive_account' },
        });
        return res.status(401).json({
          status: 'error',
          message: 'Invalid email or password.',
        });
      }

      if (user.lockedUntil && new Date(user.lockedUntil) > new Date()) {
        await recordAuditFn({
          actorId: user.id,
          actorRole: user.role,
          action: 'LOGIN_FAILED',
          resourceType: 'user',
          resourceId: user.id,
          status: 'DENIED',
          ipAddress: req.ip || null,
          metadata: { reason: 'account_locked' },
        });
        return res.status(423).json({
          status: 'error',
          message:
            'Account is temporarily locked due to multiple failed login attempts. Please try again later.',
        });
      }

      const passwordMatches = await verifyPasswordFn(parsed.data.password, user.passwordHash);
      if (!passwordMatches) {
        const updatedLockState = await recordFailedLoginFn(user.id);
        if (updatedLockState?.lockedUntil && new Date(updatedLockState.lockedUntil) > new Date()) {
          await recordAuditFn({
            actorId: user.id,
            actorRole: user.role,
            action: 'ACCOUNT_LOCKED',
            resourceType: 'user',
            resourceId: user.id,
            status: 'DENIED',
            ipAddress: req.ip || null,
            metadata: { failedAttempts: updatedLockState.failedLoginAttempts },
          });
          return res.status(423).json({
            status: 'error',
            message:
              'Account is temporarily locked due to multiple failed login attempts. Please try again later.',
          });
        }

        await recordAuditFn({
          actorId: user.id,
          actorRole: user.role,
          action: 'LOGIN_FAILED',
          resourceType: 'user',
          resourceId: user.id,
          status: 'FAILURE',
          ipAddress: req.ip || null,
          metadata: { reason: 'invalid_password' },
        });

        return res.status(401).json({
          status: 'error',
          message: 'Invalid email or password.',
        });
      }

      await resetLoginFailuresFn(user.id);

      const maxAgeMs = parseExpiresInMs(getJwtExpiresIn());
      const expiresAt = new Date(Date.now() + maxAgeMs);
      const session = await createSessionFn({
        userId: user.id,
        expiresAt,
        ipAddress: req.ip || null,
        userAgent: typeof req.get('user-agent') === 'string' ? req.get('user-agent').slice(0, 512) : null,
      });

      const token = signTokenFn({
        userId: user.id,
        role: user.role,
        sessionId: session.id,
      });
      const csrfToken = generateCsrfToken();

      setAuthCookies(res, { token, csrfToken, maxAgeMs });

      await recordAuditFn({
        actorId: user.id,
        actorRole: user.role,
        action: 'LOGIN_SUCCESS',
        resourceType: 'auth_session',
        resourceId: session.id,
        status: 'SUCCESS',
        ipAddress: req.ip || null,
      });

      return res.status(200).json({
        status: 'ok',
        message: 'Signed in successfully.',
        user: {
          id: user.id,
          email: user.email,
          fullName: user.fullName,
          role: user.role,
        },
        csrfToken,
        expiresAt: expiresAt.toISOString(),
      });
    } catch (err) {
      return next(err);
    }
  });

  router.get('/me', authenticate, (req, res) => {
    return res.status(200).json({
      status: 'ok',
      user: req.user,
      permissions: getPermissionsForRole(req.user.role),
      session: {
        expiresAt: req.auth.expiresAt,
      },
    });
  });

  router.post('/logout', authenticate, requireCsrf, async (req, res, next) => {
    try {
      await revokeSessionFn(req.auth.sessionId);
      clearAuthCookies(res);

      await recordAuditFn({
        actorId: req.auth.userId,
        actorRole: req.user.role,
        action: 'LOGOUT',
        resourceType: 'auth_session',
        resourceId: req.auth.sessionId,
        status: 'SUCCESS',
        ipAddress: req.ip || null,
      });

      return res.status(200).json({
        status: 'ok',
        message: 'Signed out successfully.',
      });
    } catch (err) {
      return next(err);
    }
  });

  return router;
}
