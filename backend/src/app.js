import cookieParser from 'cookie-parser';
import cors from 'cors';
import express from 'express';
import helmet from 'helmet';
import { verifyAccessToken } from './config/jwt.js';
import { createAuthenticateMiddleware } from './middleware/auth.middleware.js';
import { findActiveSessionById } from './repositories/session.repository.js';
import { findPublicUserById } from './repositories/user.repository.js';
import { createAdminRouter } from './routes/admin.routes.js';
import { createAuditRouter } from './routes/audit.routes.js';
import { createAuthRouter } from './routes/auth.routes.js';
import { createDocumentsRouter } from './routes/documents.routes.js';
import { createHealthRouter } from './routes/health.routes.js';
import { createRbacRouter } from './routes/rbac.routes.js';
import {
  createPublicShareRouter,
  createSharingManagementRouter,
} from './routes/sharing.routes.js';
import { safeRecordAuditEvent } from './services/audit.service.js';

/**
 * Creates and configures the Express application instance.
 * Accepts optional dependency overrides for isolated testing.
 */
export function createApp(overrides = {}) {
  const {
    checkDbConnection,
    createUser,
    hashPasswordFn,
    verifyPasswordFn,
    findUserByEmailFn,
    findUserByIdFn = findPublicUserById,
    recordFailedLoginFn,
    resetLoginFailuresFn,
    createSessionFn,
    findSessionFn = findActiveSessionById,
    revokeSessionFn,
    revokeAllUserSessionsFn,
    signTokenFn,
    verifyTokenFn = verifyAccessToken,
    registerRateLimiter,
    loginRateLimiter,
    listUsersFn,
    updateUserRoleFn,
    updateUserStatusFn,
    createDocumentFn,
    listDocumentsFn,
    findDocumentAccessFn,
    uploadObjectFn,
    downloadObjectFn,
    removeObjectFn,
    getBucketNameFn,
    uploadRateLimiter,
    upsertPermissionFn,
    listPermissionsFn,
    revokePermissionFn,
    createShareLinkFn,
    listShareLinksFn,
    revokeShareLinkFn,
    findShareByTokenHashFn,
    consumeShareByTokenHashFn,
    shareRateLimiter,
    listLogsFn,
    listAllOrderedFn,
    recordAuditFn,
  } = overrides;

  const hasMockedRepos = Boolean(
    createUser || findUserByEmailFn || createDocumentFn || findDocumentAccessFn || listLogsFn
  );
  const resolvedAuditFn =
    recordAuditFn ||
    (hasMockedRepos ? async () => null : (event) => safeRecordAuditEvent(undefined, event));

  const app = express();
  const allowedOrigin = process.env.FRONTEND_URL || 'http://localhost:5173';

  // Apply strict HTTP security headers (Phase 7 hardening)
  app.use(
    helmet({
      referrerPolicy: { policy: 'no-referrer' },
    })
  );

  // Restrict cross-origin requests to the configured frontend origin
  app.use(
    cors({
      origin: allowedOrigin,
      methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
      credentials: true,
    })
  );

  app.use(cookieParser());

  const authenticate = createAuthenticateMiddleware({
    verifyTokenFn,
    findSessionFn,
    findUserFn: findUserByIdFn,
  });

  app.use('/api/health', createHealthRouter({ checkDbConnection }));
  app.use(
    '/api/auth',
    createAuthRouter({
      createUser,
      hashPasswordFn,
      verifyPasswordFn,
      findUserByEmailFn,
      findUserByIdFn,
      recordFailedLoginFn,
      resetLoginFailuresFn,
      createSessionFn,
      findSessionFn,
      revokeSessionFn,
      signTokenFn,
      verifyTokenFn,
      registerRateLimiter,
      loginRateLimiter,
      recordAuditFn: resolvedAuditFn,
    })
  );
  app.use(
    '/api/admin',
    createAdminRouter({
      authenticate,
      listUsersFn,
      updateUserRoleFn,
      updateUserStatusFn,
      revokeAllUserSessionsFn,
      recordAuditFn: resolvedAuditFn,
    })
  );
  app.use('/api/rbac', createRbacRouter({ authenticate }));
  app.use(
    '/api/documents',
    createDocumentsRouter({
      authenticate,
      createDocumentFn,
      listDocumentsFn,
      findDocumentAccessFn,
      uploadObjectFn,
      downloadObjectFn,
      removeObjectFn,
      getBucketNameFn,
      uploadRateLimiter,
      recordAuditFn: resolvedAuditFn,
    })
  );
  app.use(
    '/api/documents',
    createSharingManagementRouter({
      authenticate,
      findDocumentAccessFn,
      findUserByEmailFn,
      findUserByIdFn,
      upsertPermissionFn,
      listPermissionsFn,
      revokePermissionFn,
      createShareLinkFn,
      listShareLinksFn,
      revokeShareLinkFn,
      recordAuditFn: resolvedAuditFn,
    })
  );
  app.use(
    '/api/shares',
    createPublicShareRouter({
      findShareByTokenHashFn,
      consumeShareByTokenHashFn,
      downloadObjectFn,
      shareRateLimiter,
      recordAuditFn: resolvedAuditFn,
    })
  );
  app.use(
    '/api/audit',
    createAuditRouter({
      authenticate,
      listLogsFn,
      listAllOrderedFn,
    })
  );

  app.use(express.json({ limit: '1mb' }));

  // Fallback handler for unknown API routes (avoid reflecting request URL)
  app.use((_req, res) => {
    res.status(404).json({
      error: 'Not Found',
      message: 'The requested API endpoint does not exist.',
    });
  });

  // Centralized error handler (generic production messages, zero stack/credential leaks)
  app.use((err, _req, res, _next) => {
    if (err?.type === 'entity.too.large') {
      return res.status(413).json({
        status: 'error',
        message: 'Request payload is too large.',
      });
    }

    if (err instanceof SyntaxError && err?.status === 400 && 'body' in err) {
      return res.status(400).json({
        status: 'error',
        message: 'Malformed JSON request body.',
      });
    }

    const safeCode = err?.code || 'INTERNAL_ERROR';
    console.error(`[VaultTrail API] Unhandled request error (${safeCode})`);

    return res.status(500).json({
      status: 'error',
      message: 'An unexpected error occurred. Please try again later.',
    });
  });

  return app;
}

const app = createApp();
export default app;
