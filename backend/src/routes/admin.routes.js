import express, { Router } from 'express';
import { noStoreCache, requireCsrf } from '../middleware/auth.middleware.js';
import {
  preventSelfModification,
  requirePermission,
  requireRole,
} from '../middleware/rbac.middleware.js';
import { revokeAllUserSessions } from '../repositories/session.repository.js';
import {
  listPublicUsers,
  updateUserActiveStatus,
  updateUserRole,
} from '../repositories/user.repository.js';
import {
  updateUserRoleSchema,
  updateUserStatusSchema,
  userIdParamSchema,
} from '../validators/admin.validator.js';

/**
 * Creates Admin-only user and role management routes.
 * Every route enforces authentication, server-side Admin RBAC,
 * CSRF protection on state changes, and self-modification prevention.
 */
export function createAdminRouter({
  authenticate,
  listUsersFn = listPublicUsers,
  updateUserRoleFn = updateUserRole,
  updateUserStatusFn = updateUserActiveStatus,
  revokeAllUserSessionsFn = revokeAllUserSessions,
  recordAuditFn = async () => null,
} = {}) {
  const router = Router();

  router.use(noStoreCache);
  router.use(express.json({ limit: '16kb' }));
  router.use(authenticate);
  router.use(requireRole('Admin'));

  router.get('/users', requirePermission('users:list'), async (_req, res, next) => {
    try {
      const users = await listUsersFn();
      return res.status(200).json({
        status: 'ok',
        users,
      });
    } catch (err) {
      return next(err);
    }
  });

  router.patch(
    '/users/:userId/role',
    requireCsrf,
    requirePermission('users:manage_role'),
    preventSelfModification((req) => req.params.userId),
    async (req, res, next) => {
      try {
        const paramParsed = userIdParamSchema.safeParse(req.params);
        if (!paramParsed.success) {
          return res.status(400).json({
            status: 'error',
            message: 'Invalid user identifier.',
          });
        }

        const bodyParsed = updateUserRoleSchema.safeParse(req.body);
        if (!bodyParsed.success) {
          return res.status(400).json({
            status: 'error',
            message: 'Invalid role update payload.',
          });
        }

        const updatedUser = await updateUserRoleFn(
          paramParsed.data.userId,
          bodyParsed.data.role
        );
        if (!updatedUser) {
          return res.status(404).json({
            status: 'error',
            message: 'Target user not found.',
          });
        }

        await revokeAllUserSessionsFn(paramParsed.data.userId);

        await recordAuditFn({
          actorId: req.auth.userId,
          actorRole: req.user.role,
          action: 'USER_ROLE_UPDATED',
          resourceType: 'user',
          resourceId: updatedUser.id,
          status: 'SUCCESS',
          ipAddress: req.ip || null,
          metadata: { newRole: updatedUser.role },
        });

        return res.status(200).json({
          status: 'ok',
          message: 'User role updated successfully.',
          user: updatedUser,
        });
      } catch (err) {
        return next(err);
      }
    }
  );

  router.patch(
    '/users/:userId/status',
    requireCsrf,
    requirePermission('users:manage_status'),
    preventSelfModification((req) => req.params.userId),
    async (req, res, next) => {
      try {
        const paramParsed = userIdParamSchema.safeParse(req.params);
        if (!paramParsed.success) {
          return res.status(400).json({
            status: 'error',
            message: 'Invalid user identifier.',
          });
        }

        const bodyParsed = updateUserStatusSchema.safeParse(req.body);
        if (!bodyParsed.success) {
          return res.status(400).json({
            status: 'error',
            message: 'Invalid account status payload.',
          });
        }

        const updatedUser = await updateUserStatusFn(
          paramParsed.data.userId,
          bodyParsed.data.isActive
        );
        if (!updatedUser) {
          return res.status(404).json({
            status: 'error',
            message: 'Target user not found.',
          });
        }

        if (!bodyParsed.data.isActive) {
          await revokeAllUserSessionsFn(paramParsed.data.userId);
        }

        await recordAuditFn({
          actorId: req.auth.userId,
          actorRole: req.user.role,
          action: 'USER_STATUS_UPDATED',
          resourceType: 'user',
          resourceId: updatedUser.id,
          status: 'SUCCESS',
          ipAddress: req.ip || null,
          metadata: { isActive: updatedUser.isActive },
        });

        return res.status(200).json({
          status: 'ok',
          message: `Account ${bodyParsed.data.isActive ? 'activated' : 'deactivated'} successfully.`,
          user: updatedUser,
        });
      } catch (err) {
        return next(err);
      }
    }
  );

  return router;
}
