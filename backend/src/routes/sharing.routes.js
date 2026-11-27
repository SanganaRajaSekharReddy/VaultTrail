import crypto from 'node:crypto';
import express, { Router } from 'express';
import { downloadPrivateObject } from '../config/storage.js';
import { noStoreCache, requireCsrf } from '../middleware/auth.middleware.js';
import { createRateLimiter } from '../middleware/rateLimit.js';
import { requirePermission } from '../middleware/rbac.middleware.js';
import { findDocumentAccessRecord } from '../repositories/document.repository.js';
import {
  consumeValidSharingLinkByTokenHash,
  createSharingLinkRecord,
  findShareLinkAccessByTokenHash,
  generateRawShareToken,
  hashShareToken,
  listDocumentPermissions,
  listSharingLinksForDocument,
  revokeDocumentPermission,
  revokeSharingLink,
  upsertDocumentPermission,
} from '../repositories/sharing.repository.js';
import { findUserAuthByEmail, findPublicUserById } from '../repositories/user.repository.js';
import { safeRecordAuditEvent } from '../services/audit.service.js';
import { documentIdParamSchema } from '../validators/document.validator.js';
import {
  createShareLinkSchema,
  grantPermissionSchema,
  revokePermissionParamsSchema,
  shareLinkParamsSchema,
  shareTokenParamSchema,
} from '../validators/sharing.validator.js';

function verifySha256ConstantTime(buffer, expectedHex) {
  const actualHex = crypto.createHash('sha256').update(buffer).digest('hex');
  const bufActual = Buffer.from(actualHex, 'utf8');
  const bufExpected = Buffer.from(String(expectedHex || ''), 'utf8');
  return bufActual.length === bufExpected.length && crypto.timingSafeEqual(bufActual, bufExpected);
}

function buildSafeAttachmentHeader(filename) {
  const cleaned = String(filename || 'document')
    .replace(/["\\\r\n]/g, '_')
    .replace(/[^\x20-\x7E]/g, '_');
  const encoded = encodeURIComponent(String(filename || 'document'));
  return `attachment; filename="${cleaned}"; filename*=UTF-8''${encoded}`;
}

/**
 * Checks whether the authenticated user can manage sharing/permissions
 * for a document (Admin, document owner, or active 'manage' grant).
 */
function canManageDocumentSharing(access, user) {
  if (!access || !access.authorized) return false;
  if (user.role === 'Admin') return true;
  if (access.document.ownerId === user.id) return true;
  return access.document.permissionLevel === 'manage';
}

/**
 * Creates authenticated sharing management routes (mounted at /api/documents)
 * and public expiring token redemption routes (mounted at /api/shares).
 */
export function createSharingManagementRouter({
  authenticate,
  findDocumentAccessFn = findDocumentAccessRecord,
  findUserByEmailFn = findUserAuthByEmail,
  findUserByIdFn = findPublicUserById,
  upsertPermissionFn = upsertDocumentPermission,
  listPermissionsFn = listDocumentPermissions,
  revokePermissionFn = revokeDocumentPermission,
  createShareLinkFn = createSharingLinkRecord,
  listShareLinksFn = listSharingLinksForDocument,
  revokeShareLinkFn = revokeSharingLink,
  recordAuditFn = (event) => safeRecordAuditEvent(undefined, event),
} = {}) {
  const router = Router();

  router.use(noStoreCache);
  router.use(express.json({ limit: '16kb' }));
  router.use(authenticate);

  // List explicit permissions for a document
  router.get(
    '/:documentId/permissions',
    requirePermission('documents:share_manage'),
    async (req, res, next) => {
      try {
        const paramParsed = documentIdParamSchema.safeParse(req.params);
        if (!paramParsed.success) {
          return res.status(400).json({ status: 'error', message: 'Invalid document identifier.' });
        }

        const access = await findDocumentAccessFn(paramParsed.data.documentId, {
          userId: req.auth.userId,
          role: req.user.role,
        });

        if (!access) {
          return res.status(404).json({ status: 'error', message: 'Document not found.' });
        }

        if (!canManageDocumentSharing(access, req.user)) {
          await recordAuditFn({
            actorId: req.auth.userId,
            actorRole: req.user.role,
            action: 'DOCUMENT_ACCESS_DENIED',
            resourceType: 'document',
            resourceId: access.document.id,
            status: 'DENIED',
            ipAddress: req.ip || null,
            metadata: { operation: 'list_permissions' },
          });
          return res.status(403).json({
            status: 'error',
            message: 'Forbidden: you do not have permission to manage sharing for this document.',
          });
        }

        const permissions = await listPermissionsFn(access.document.id);
        return res.status(200).json({ status: 'ok', permissions });
      } catch (err) {
        return next(err);
      }
    }
  );

  // Grant or update role-based document permission
  router.post(
    '/:documentId/permissions',
    requireCsrf,
    requirePermission('documents:share_manage'),
    async (req, res, next) => {
      try {
        const paramParsed = documentIdParamSchema.safeParse(req.params);
        if (!paramParsed.success) {
          return res.status(400).json({ status: 'error', message: 'Invalid document identifier.' });
        }

        const bodyParsed = grantPermissionSchema.safeParse(req.body);
        if (!bodyParsed.success) {
          return res.status(400).json({
            status: 'error',
            message: bodyParsed.error.issues[0]?.message || 'Invalid permission payload.',
          });
        }

        const access = await findDocumentAccessFn(paramParsed.data.documentId, {
          userId: req.auth.userId,
          role: req.user.role,
        });

        if (!access) {
          return res.status(404).json({ status: 'error', message: 'Document not found.' });
        }

        if (!canManageDocumentSharing(access, req.user)) {
          await recordAuditFn({
            actorId: req.auth.userId,
            actorRole: req.user.role,
            action: 'DOCUMENT_ACCESS_DENIED',
            resourceType: 'document',
            resourceId: access.document.id,
            status: 'DENIED',
            ipAddress: req.ip || null,
            metadata: { operation: 'grant_permission' },
          });
          return res.status(403).json({
            status: 'error',
            message: 'Forbidden: you cannot grant permissions on this document.',
          });
        }

        let targetUser = null;
        if (bodyParsed.data.userId) {
          targetUser = await findUserByIdFn(bodyParsed.data.userId);
        } else if (bodyParsed.data.email) {
          targetUser = await findUserByEmailFn(bodyParsed.data.email);
        }

        if (!targetUser || !targetUser.isActive) {
          return res.status(404).json({
            status: 'error',
            message: 'Target active user not found.',
          });
        }

        if (targetUser.id === access.document.ownerId) {
          return res.status(400).json({
            status: 'error',
            message: 'Document owner already holds full access.',
          });
        }

        // Preserve separation of duties: Auditors cannot be granted document access
        if (targetUser.role === 'Auditor') {
          return res.status(400).json({
            status: 'error',
            message: 'Auditor accounts cannot be granted document vault access.',
          });
        }

        const expiresAt = bodyParsed.data.expiresInMinutes
          ? new Date(Date.now() + bodyParsed.data.expiresInMinutes * 60 * 1000).toISOString()
          : null;

        const permission = await upsertPermissionFn({
          documentId: access.document.id,
          userId: targetUser.id,
          permissionLevel: bodyParsed.data.permissionLevel,
          grantedBy: req.auth.userId,
          expiresAt,
        });

        await recordAuditFn({
          actorId: req.auth.userId,
          actorRole: req.user.role,
          action: 'DOCUMENT_PERMISSION_GRANTED',
          resourceType: 'document',
          resourceId: access.document.id,
          status: 'SUCCESS',
          ipAddress: req.ip || null,
          metadata: {
            targetUserId: targetUser.id,
            permissionLevel: permission.permissionLevel,
            expiresAt,
          },
        });

        return res.status(201).json({
          status: 'ok',
          message: 'Document permission granted successfully.',
          permission,
        });
      } catch (err) {
        return next(err);
      }
    }
  );

  // Revoke explicit user permission
  router.delete(
    '/:documentId/permissions/:targetUserId',
    requireCsrf,
    requirePermission('documents:share_manage'),
    async (req, res, next) => {
      try {
        const paramParsed = revokePermissionParamsSchema.safeParse(req.params);
        if (!paramParsed.success) {
          return res.status(400).json({ status: 'error', message: 'Invalid parameters.' });
        }

        const access = await findDocumentAccessFn(paramParsed.data.documentId, {
          userId: req.auth.userId,
          role: req.user.role,
        });

        if (!access) {
          return res.status(404).json({ status: 'error', message: 'Document not found.' });
        }

        if (!canManageDocumentSharing(access, req.user)) {
          await recordAuditFn({
            actorId: req.auth.userId,
            actorRole: req.user.role,
            action: 'DOCUMENT_ACCESS_DENIED',
            resourceType: 'document',
            resourceId: access.document.id,
            status: 'DENIED',
            ipAddress: req.ip || null,
            metadata: { operation: 'revoke_permission' },
          });
          return res.status(403).json({
            status: 'error',
            message: 'Forbidden: you cannot revoke permissions on this document.',
          });
        }

        const revoked = await revokePermissionFn({
          documentId: access.document.id,
          targetUserId: paramParsed.data.targetUserId,
        });

        if (!revoked) {
          return res.status(404).json({
            status: 'error',
            message: 'Active permission grant not found.',
          });
        }

        await recordAuditFn({
          actorId: req.auth.userId,
          actorRole: req.user.role,
          action: 'DOCUMENT_PERMISSION_REVOKED',
          resourceType: 'document',
          resourceId: access.document.id,
          status: 'SUCCESS',
          ipAddress: req.ip || null,
          metadata: { targetUserId: paramParsed.data.targetUserId },
        });

        return res.status(200).json({
          status: 'ok',
          message: 'Document permission revoked successfully.',
          permission: revoked,
        });
      } catch (err) {
        return next(err);
      }
    }
  );

  // List sharing links for a document
  router.get(
    '/:documentId/shares',
    requirePermission('documents:share_manage'),
    async (req, res, next) => {
      try {
        const paramParsed = documentIdParamSchema.safeParse(req.params);
        if (!paramParsed.success) {
          return res.status(400).json({ status: 'error', message: 'Invalid document identifier.' });
        }

        const access = await findDocumentAccessFn(paramParsed.data.documentId, {
          userId: req.auth.userId,
          role: req.user.role,
        });

        if (!access) {
          return res.status(404).json({ status: 'error', message: 'Document not found.' });
        }

        if (!canManageDocumentSharing(access, req.user)) {
          await recordAuditFn({
            actorId: req.auth.userId,
            actorRole: req.user.role,
            action: 'DOCUMENT_ACCESS_DENIED',
            resourceType: 'document',
            resourceId: access.document.id,
            status: 'DENIED',
            ipAddress: req.ip || null,
            metadata: { operation: 'list_shares' },
          });
          return res.status(403).json({
            status: 'error',
            message: 'Forbidden: you do not have permission to view sharing links.',
          });
        }

        const links = await listShareLinksFn(access.document.id);
        return res.status(200).json({ status: 'ok', links });
      } catch (err) {
        return next(err);
      }
    }
  );

  // Create an expiring, revocable sharing link (raw token returned once, SHA-256 hash stored)
  router.post(
    '/:documentId/shares',
    requireCsrf,
    requirePermission('documents:share_manage'),
    async (req, res, next) => {
      try {
        const paramParsed = documentIdParamSchema.safeParse(req.params);
        if (!paramParsed.success) {
          return res.status(400).json({ status: 'error', message: 'Invalid document identifier.' });
        }

        const bodyParsed = createShareLinkSchema.safeParse(req.body || {});
        if (!bodyParsed.success) {
          return res.status(400).json({
            status: 'error',
            message: bodyParsed.error.issues[0]?.message || 'Invalid sharing link payload.',
          });
        }

        const access = await findDocumentAccessFn(paramParsed.data.documentId, {
          userId: req.auth.userId,
          role: req.user.role,
        });

        if (!access) {
          return res.status(404).json({ status: 'error', message: 'Document not found.' });
        }

        if (!canManageDocumentSharing(access, req.user)) {
          await recordAuditFn({
            actorId: req.auth.userId,
            actorRole: req.user.role,
            action: 'DOCUMENT_ACCESS_DENIED',
            resourceType: 'document',
            resourceId: access.document.id,
            status: 'DENIED',
            ipAddress: req.ip || null,
            metadata: { operation: 'create_share' },
          });
          return res.status(403).json({
            status: 'error',
            message: 'Forbidden: you cannot create sharing links for this document.',
          });
        }

        const rawToken = generateRawShareToken();
        const tokenHash = hashShareToken(rawToken);
        const expiresAt = new Date(
          Date.now() + bodyParsed.data.expiresInMinutes * 60 * 1000
        ).toISOString();

        const link = await createShareLinkFn({
          documentId: access.document.id,
          createdBy: req.auth.userId,
          tokenHash,
          label: bodyParsed.data.label || null,
          expiresAt,
          maxAccessCount: bodyParsed.data.maxAccessCount || null,
        });

        await recordAuditFn({
          actorId: req.auth.userId,
          actorRole: req.user.role,
          action: 'SHARE_LINK_CREATED',
          resourceType: 'sharing_link',
          resourceId: link.id,
          status: 'SUCCESS',
          ipAddress: req.ip || null,
          metadata: {
            documentId: access.document.id,
            expiresAt,
            maxAccessCount: link.maxAccessCount,
          },
        });

        return res.status(201).json({
          status: 'ok',
          message: 'Expiring share link created. Copy the token now; it cannot be viewed again.',
          shareToken: rawToken,
          link,
        });
      } catch (err) {
        return next(err);
      }
    }
  );

  // Revoke an active sharing link immediately
  router.post(
    '/:documentId/shares/:linkId/revoke',
    requireCsrf,
    requirePermission('documents:share_manage'),
    async (req, res, next) => {
      try {
        const paramParsed = shareLinkParamsSchema.safeParse(req.params);
        if (!paramParsed.success) {
          return res.status(400).json({ status: 'error', message: 'Invalid parameters.' });
        }

        const access = await findDocumentAccessFn(paramParsed.data.documentId, {
          userId: req.auth.userId,
          role: req.user.role,
        });

        if (!access) {
          return res.status(404).json({ status: 'error', message: 'Document not found.' });
        }

        if (!canManageDocumentSharing(access, req.user)) {
          await recordAuditFn({
            actorId: req.auth.userId,
            actorRole: req.user.role,
            action: 'DOCUMENT_ACCESS_DENIED',
            resourceType: 'document',
            resourceId: access.document.id,
            status: 'DENIED',
            ipAddress: req.ip || null,
            metadata: { operation: 'revoke_share' },
          });
          return res.status(403).json({
            status: 'error',
            message: 'Forbidden: you cannot revoke sharing links for this document.',
          });
        }

        const revoked = await revokeShareLinkFn({
          linkId: paramParsed.data.linkId,
          documentId: access.document.id,
          revokedBy: req.auth.userId,
        });

        if (!revoked) {
          return res.status(404).json({
            status: 'error',
            message: 'Active sharing link not found.',
          });
        }

        await recordAuditFn({
          actorId: req.auth.userId,
          actorRole: req.user.role,
          action: 'SHARE_LINK_REVOKED',
          resourceType: 'sharing_link',
          resourceId: revoked.id,
          status: 'SUCCESS',
          ipAddress: req.ip || null,
          metadata: { documentId: access.document.id },
        });

        return res.status(200).json({
          status: 'ok',
          message: 'Sharing link revoked immediately.',
          link: revoked,
        });
      } catch (err) {
        return next(err);
      }
    }
  );

  return router;
}

/**
 * Creates public token-redemption routes (/api/shares/:token) with rate limiting,
 * expiration/revocation enforcement, SHA-256 verification, and audit logging.
 */
export function createPublicShareRouter({
  findShareByTokenHashFn = findShareLinkAccessByTokenHash,
  consumeShareByTokenHashFn = consumeValidSharingLinkByTokenHash,
  downloadObjectFn = downloadPrivateObject,
  shareRateLimiter = null,
  recordAuditFn = (event) => safeRecordAuditEvent(undefined, event),
} = {}) {
  const router = Router();

  const limiter =
    shareRateLimiter ||
    createRateLimiter({
      windowMs: Number(process.env.SHARE_RATE_LIMIT_WINDOW_MS) || 15 * 60 * 1000,
      maxRequests: Number(process.env.SHARE_RATE_LIMIT_MAX) || 30,
      message: 'Too many share link requests. Please try again later.',
    });

  router.use(noStoreCache);
  router.use(limiter);

  router.get('/:token', async (req, res, next) => {
    try {
      const paramParsed = shareTokenParamSchema.safeParse(req.params);
      if (!paramParsed.success) {
        return res.status(400).json({ status: 'error', message: 'Invalid share token format.' });
      }

      const tokenHash = hashShareToken(paramParsed.data.token.toLowerCase());
      const lookup = await findShareByTokenHashFn(tokenHash);

      if (lookup.status !== 'VALID') {
        await recordAuditFn({
          actorId: null,
          actorRole: 'Anonymous',
          action: 'SHARE_LINK_DENIED',
          resourceType: 'sharing_link',
          resourceId: lookup.linkId || null,
          status: 'DENIED',
          ipAddress: req.ip || null,
          metadata: { reason: lookup.status },
        });

        if (lookup.status === 'NOT_FOUND') {
          return res.status(404).json({ status: 'error', message: 'Sharing link not found.' });
        }
        return res.status(410).json({
          status: 'error',
          message: 'This sharing link is expired, revoked, or reached its download limit.',
        });
      }

      return res.status(200).json({
        status: 'ok',
        share: {
          label: lookup.record.label,
          expiresAt: lookup.record.expiresAt,
          maxAccessCount: lookup.record.maxAccessCount,
          accessCount: lookup.record.accessCount,
          document: lookup.record.document,
        },
      });
    } catch (err) {
      return next(err);
    }
  });

  router.get('/:token/download', async (req, res, next) => {
    try {
      const paramParsed = shareTokenParamSchema.safeParse(req.params);
      if (!paramParsed.success) {
        return res.status(400).json({ status: 'error', message: 'Invalid share token format.' });
      }

      const tokenHash = hashShareToken(paramParsed.data.token.toLowerCase());
      const lookup = await consumeShareByTokenHashFn(tokenHash);

      if (lookup.status !== 'VALID') {
        await recordAuditFn({
          actorId: null,
          actorRole: 'Anonymous',
          action: 'SHARE_LINK_DENIED',
          resourceType: 'sharing_link',
          resourceId: lookup.linkId || null,
          status: 'DENIED',
          ipAddress: req.ip || null,
          metadata: { reason: lookup.status, mode: 'download' },
        });

        if (lookup.status === 'NOT_FOUND') {
          return res.status(404).json({ status: 'error', message: 'Sharing link not found.' });
        }
        return res.status(410).json({
          status: 'error',
          message: 'This sharing link is expired, revoked, or reached its download limit.',
        });
      }

      const { document, storageRef, linkId } = lookup.record;
      const fileBuffer = await downloadObjectFn(storageRef);

      if (!verifySha256ConstantTime(fileBuffer, document.sha256Hash)) {
        await recordAuditFn({
          actorId: null,
          actorRole: 'Anonymous',
          action: 'DOCUMENT_INTEGRITY_FAILED',
          resourceType: 'document',
          resourceId: document.id,
          status: 'FAILURE',
          ipAddress: req.ip || null,
          metadata: { viaShareLinkId: linkId },
        });
        return res.status(500).json({
          status: 'error',
          message: 'Document integrity verification failed.',
        });
      }

      await recordAuditFn({
        actorId: null,
        actorRole: 'Anonymous',
        action: 'SHARE_LINK_ACCESSED',
        resourceType: 'sharing_link',
        resourceId: linkId,
        status: 'SUCCESS',
        ipAddress: req.ip || null,
        metadata: { documentId: document.id },
      });

      res.setHeader('Content-Type', document.mimeType);
      res.setHeader('Content-Length', String(fileBuffer.length));
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader(
        'Content-Disposition',
        buildSafeAttachmentHeader(document.originalFilename)
      );
      res.setHeader('X-VaultTrail-SHA256', document.sha256Hash);

      return res.status(200).send(fileBuffer);
    } catch (err) {
      if (err?.status === 503 || err?.status === 502) {
        return res.status(err.status).json({ status: 'error', message: err.message });
      }
      return next(err);
    }
  });

  return router;
}
