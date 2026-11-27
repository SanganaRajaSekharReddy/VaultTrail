import { Router } from 'express';
import { getPermissionsForRole } from '../config/rbac.js';
import { noStoreCache } from '../middleware/auth.middleware.js';
import { requirePermission, requireRole } from '../middleware/rbac.middleware.js';

/**
 * Creates role-gated capability routes for server-verified RBAC enforcement.
 */
export function createRbacRouter({ authenticate } = {}) {
  const router = Router();

  router.use(noStoreCache);
  router.use(authenticate);

  router.get('/permissions', (req, res) => {
    return res.status(200).json({
      status: 'ok',
      role: req.user.role,
      permissions: getPermissionsForRole(req.user.role),
    });
  });

  router.get(
    '/manager/overview',
    requireRole('Admin', 'Manager'),
    requirePermission('documents:approve'),
    (req, res) => {
      return res.status(200).json({
        status: 'ok',
        workspace: 'Manager Governance',
        role: req.user.role,
        message: 'Access granted to Manager governance controls.',
      });
    }
  );

  router.get(
    '/audit/overview',
    requireRole('Admin', 'Auditor'),
    requirePermission('audit:read', 'audit:verify'),
    (req, res) => {
      return res.status(200).json({
        status: 'ok',
        workspace: 'Audit & Integrity Verification',
        role: req.user.role,
        message: 'Access granted to Auditor integrity verification controls.',
      });
    }
  );

  return router;
}
