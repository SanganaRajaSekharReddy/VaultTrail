import { Router } from 'express';
import { noStoreCache } from '../middleware/auth.middleware.js';
import { requirePermission, requireRole } from '../middleware/rbac.middleware.js';
import {
  listAllAuditLogsOrdered,
  listAuditLogs,
} from '../repositories/audit.repository.js';
import { detectSuspiciousActivity } from '../services/audit.service.js';
import { verifyAuditLogChain } from '../utils/auditHash.js';

/**
 * Creates Auditor and Admin routes for tamper-evident audit logs,
 * cryptographic chain verification, and security monitoring.
 */
export function createAuditRouter({
  authenticate,
  listLogsFn = listAuditLogs,
  listAllOrderedFn = listAllAuditLogsOrdered,
} = {}) {
  const router = Router();

  router.use(noStoreCache);
  router.use(authenticate);
  router.use(requireRole('Admin', 'Auditor'));

  router.get('/logs', requirePermission('audit:read'), async (req, res, next) => {
    try {
      const limit = Number(req.query?.limit) || 50;
      const offset = Number(req.query?.offset) || 0;
      const action = typeof req.query?.action === 'string' ? req.query.action : '';
      const status = typeof req.query?.status === 'string' ? req.query.status : '';

      const logs = await listLogsFn({ limit, offset, action, status });
      return res.status(200).json({
        status: 'ok',
        logs,
      });
    } catch (err) {
      return next(err);
    }
  });

  router.get('/verify', requirePermission('audit:verify'), async (_req, res, next) => {
    try {
      const orderedLogs = await listAllOrderedFn();
      const verification = verifyAuditLogChain(orderedLogs);

      return res.status(200).json({
        status: 'ok',
        ...verification,
      });
    } catch (err) {
      return next(err);
    }
  });

  router.get('/monitoring', requirePermission('security:monitor'), async (_req, res, next) => {
    try {
      const orderedLogs = await listAllOrderedFn();
      const verification = verifyAuditLogChain(orderedLogs);
      const { metrics, alerts } = detectSuspiciousActivity(orderedLogs, verification);
      const recentEvents = [...orderedLogs].reverse().slice(0, 25);

      return res.status(200).json({
        status: 'ok',
        chainVerification: verification,
        metrics,
        alerts,
        recentEvents,
      });
    } catch (err) {
      return next(err);
    }
  });

  return router;
}
