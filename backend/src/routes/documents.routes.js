import crypto from 'node:crypto';
import { Router } from 'express';
import multer from 'multer';
import {
  DEFAULT_STORAGE_BUCKET,
  downloadPrivateObject,
  getStorageConfig,
  removePrivateObject,
  uploadPrivateObject,
} from '../config/storage.js';
import { noStoreCache, requireCsrf } from '../middleware/auth.middleware.js';
import { createRateLimiter } from '../middleware/rateLimit.js';
import { requirePermission } from '../middleware/rbac.middleware.js';
import {
  createDocumentRecord,
  findDocumentAccessRecord,
  listAccessibleDocuments,
} from '../repositories/document.repository.js';
import {
  generateStorageObjectPath,
  MAX_DOCUMENT_SIZE_BYTES,
  validateDocumentUpload,
} from '../utils/fileValidator.js';
import {
  documentIdParamSchema,
  uploadDocumentBodySchema,
} from '../validators/document.validator.js';

function verifySha256ConstantTime(buffer, expectedHex) {
  const actualHex = crypto.createHash('sha256').update(buffer).digest('hex');
  const bufActual = Buffer.from(actualHex, 'utf8');
  const bufExpected = Buffer.from(String(expectedHex || ''), 'utf8');
  const match =
    bufActual.length === bufExpected.length && crypto.timingSafeEqual(bufActual, bufExpected);
  return { match, actualHex };
}

function buildSafeAttachmentHeader(filename) {
  const cleaned = String(filename || 'document')
    .replace(/["\\\r\n]/g, '_')
    .replace(/[^\x20-\x7E]/g, '_');
  const encoded = encodeURIComponent(String(filename || 'document'));
  return `attachment; filename="${cleaned}"; filename*=UTF-8''${encoded}`;
}

/**
 * Creates authenticated, RBAC-enforced private document vault routes.
 */
export function createDocumentsRouter({
  authenticate,
  createDocumentFn = createDocumentRecord,
  listDocumentsFn = listAccessibleDocuments,
  findDocumentAccessFn = findDocumentAccessRecord,
  uploadObjectFn = uploadPrivateObject,
  downloadObjectFn = downloadPrivateObject,
  removeObjectFn = removePrivateObject,
  getBucketNameFn = () => getStorageConfig().bucket || DEFAULT_STORAGE_BUCKET,
  uploadRateLimiter = null,
  recordAuditFn = async () => null,
} = {}) {
  const router = Router();

  const uploaderLimiter =
    uploadRateLimiter ||
    createRateLimiter({
      windowMs: Number(process.env.UPLOAD_RATE_LIMIT_WINDOW_MS) || 15 * 60 * 1000,
      maxRequests: Number(process.env.UPLOAD_RATE_LIMIT_MAX) || 20,
      message: 'Too many document upload attempts. Please try again later.',
    });

  const upload = multer({
    storage: multer.memoryStorage(),
    limits: {
      fileSize: MAX_DOCUMENT_SIZE_BYTES,
      files: 1,
    },
  });

  function handleUploadMiddleware(req, res, next) {
    upload.single('file')(req, res, (err) => {
      if (!err) {
        return next();
      }

      if (err instanceof multer.MulterError) {
        if (err.code === 'LIMIT_FILE_SIZE') {
          return res.status(413).json({
            status: 'error',
            message: 'Uploaded file exceeds the 10 MB maximum size limit.',
          });
        }
        return res.status(400).json({
          status: 'error',
          message: 'Invalid file upload request.',
        });
      }

      return next(err);
    });
  }

  router.use(noStoreCache);
  router.use(authenticate);

  router.get('/', requirePermission('documents:read_own'), async (req, res, next) => {
    try {
      const documents = await listDocumentsFn({
        userId: req.auth.userId,
        role: req.user.role,
      });

      return res.status(200).json({
        status: 'ok',
        documents,
      });
    } catch (err) {
      return next(err);
    }
  });

  router.post(
    '/',
    requireCsrf,
    requirePermission('documents:upload'),
    uploaderLimiter,
    handleUploadMiddleware,
    async (req, res, next) => {
      let uploadedRef = null;

      try {
        if (!req.file) {
          return res.status(400).json({
            status: 'error',
            message: 'A document file is required.',
          });
        }

        const bodyParsed = uploadDocumentBodySchema.safeParse({
          title:
            typeof req.body?.title === 'string' && req.body.title.trim().length > 0
              ? req.body.title
              : undefined,
        });

        if (!bodyParsed.success) {
          return res.status(400).json({
            status: 'error',
            message: bodyParsed.error.issues[0]?.message || 'Invalid document metadata.',
          });
        }

        const validatedFile = validateDocumentUpload({
          originalname: req.file.originalname,
          mimetype: req.file.mimetype,
          buffer: req.file.buffer,
        });

        const title = bodyParsed.data.title || validatedFile.originalFilename;
        const bucket = getBucketNameFn();
        const objectPath = generateStorageObjectPath(validatedFile.extension);

        uploadedRef = await uploadObjectFn({
          bucket,
          objectPath,
          buffer: req.file.buffer,
          mimeType: validatedFile.mimeType,
        });

        const document = await createDocumentFn({
          ownerId: req.auth.userId,
          title,
          originalFilename: validatedFile.originalFilename,
          mimeType: validatedFile.mimeType,
          sizeBytes: validatedFile.sizeBytes,
          sha256Hash: validatedFile.sha256Hash,
          storageBucket: uploadedRef.bucket,
          storageObjectPath: uploadedRef.objectPath,
        });

        await recordAuditFn({
          actorId: req.auth.userId,
          actorRole: req.user.role,
          action: 'DOCUMENT_UPLOADED',
          resourceType: 'document',
          resourceId: document.id,
          status: 'SUCCESS',
          ipAddress: req.ip || null,
          metadata: {
            mimeType: document.mimeType,
            sizeBytes: document.sizeBytes,
            sha256Hash: document.sha256Hash,
          },
        });

        return res.status(201).json({
          status: 'ok',
          message: 'Document uploaded and verified successfully.',
          document,
        });
      } catch (err) {
        // Prevent orphaned objects in private storage if metadata persistence fails
        if (uploadedRef) {
          try {
            await removeObjectFn(uploadedRef);
          } catch (cleanupErr) {
            console.error(
              '[VaultTrail Vault] Failed to clean up storage object after DB error:',
              cleanupErr?.code || 'CLEANUP_ERROR'
            );
          }
        }

        if (err?.status === 400 || err?.status === 413 || err?.status === 503) {
          return res.status(err.status).json({
            status: 'error',
            message: err.message,
          });
        }

        if (err?.code === 'STORAGE_UPLOAD_FAILED') {
          return res.status(502).json({
            status: 'error',
            message: 'Unable to store document in private vault.',
          });
        }

        return next(err);
      }
    }
  );

  router.get('/:documentId', requirePermission('documents:read_own'), async (req, res, next) => {
    try {
      const paramParsed = documentIdParamSchema.safeParse(req.params);
      if (!paramParsed.success) {
        return res.status(400).json({
          status: 'error',
          message: 'Invalid document identifier.',
        });
      }

      const access = await findDocumentAccessFn(paramParsed.data.documentId, {
        userId: req.auth.userId,
        role: req.user.role,
      });

      if (!access) {
        return res.status(404).json({
          status: 'error',
          message: 'Document not found.',
        });
      }

      if (!access.authorized) {
        await recordAuditFn({
          actorId: req.auth.userId,
          actorRole: req.user.role,
          action: 'DOCUMENT_ACCESS_DENIED',
          resourceType: 'document',
          resourceId: access.document.id,
          status: 'DENIED',
          ipAddress: req.ip || null,
          metadata: { operation: 'view_metadata' },
        });
        return res.status(403).json({
          status: 'error',
          message: 'Forbidden: you do not have permission to access this document.',
        });
      }

      return res.status(200).json({
        status: 'ok',
        document: access.document,
      });
    } catch (err) {
      return next(err);
    }
  });

  router.get(
    '/:documentId/verify',
    requirePermission('documents:read_own'),
    async (req, res, next) => {
      try {
        const paramParsed = documentIdParamSchema.safeParse(req.params);
        if (!paramParsed.success) {
          return res.status(400).json({
            status: 'error',
            message: 'Invalid document identifier.',
          });
        }

        const access = await findDocumentAccessFn(paramParsed.data.documentId, {
          userId: req.auth.userId,
          role: req.user.role,
        });

        if (!access) {
          return res.status(404).json({
            status: 'error',
            message: 'Document not found.',
          });
        }

        if (!access.authorized) {
          await recordAuditFn({
            actorId: req.auth.userId,
            actorRole: req.user.role,
            action: 'DOCUMENT_ACCESS_DENIED',
            resourceType: 'document',
            resourceId: access.document.id,
            status: 'DENIED',
            ipAddress: req.ip || null,
            metadata: { operation: 'verify_integrity' },
          });
          return res.status(403).json({
            status: 'error',
            message: 'Forbidden: you do not have permission to verify this document.',
          });
        }

        const fileBuffer = await downloadObjectFn(access.storageRef);
        const { match, actualHex } = verifySha256ConstantTime(
          fileBuffer,
          access.document.sha256Hash
        );

        await recordAuditFn({
          actorId: req.auth.userId,
          actorRole: req.user.role,
          action: match ? 'DOCUMENT_INTEGRITY_VERIFIED' : 'DOCUMENT_INTEGRITY_FAILED',
          resourceType: 'document',
          resourceId: access.document.id,
          status: match ? 'SUCCESS' : 'FAILURE',
          ipAddress: req.ip || null,
        });

        return res.status(200).json({
          status: 'ok',
          documentId: access.document.id,
          integrity: match ? 'verified' : 'tampered',
          expectedSha256: access.document.sha256Hash,
          actualSha256: actualHex,
          verifiedAt: new Date().toISOString(),
        });
      } catch (err) {
        if (err?.status === 503 || err?.status === 502) {
          return res.status(err.status).json({
            status: 'error',
            message: err.message,
          });
        }
        return next(err);
      }
    }
  );

  router.get(
    '/:documentId/download',
    requirePermission('documents:read_own'),
    async (req, res, next) => {
      try {
        const paramParsed = documentIdParamSchema.safeParse(req.params);
        if (!paramParsed.success) {
          return res.status(400).json({
            status: 'error',
            message: 'Invalid document identifier.',
          });
        }

        const access = await findDocumentAccessFn(paramParsed.data.documentId, {
          userId: req.auth.userId,
          role: req.user.role,
        });

        if (!access) {
          return res.status(404).json({
            status: 'error',
            message: 'Document not found.',
          });
        }

        if (!access.authorized) {
          await recordAuditFn({
            actorId: req.auth.userId,
            actorRole: req.user.role,
            action: 'DOCUMENT_ACCESS_DENIED',
            resourceType: 'document',
            resourceId: access.document.id,
            status: 'DENIED',
            ipAddress: req.ip || null,
            metadata: { operation: 'download' },
          });
          return res.status(403).json({
            status: 'error',
            message: 'Forbidden: you do not have permission to download this document.',
          });
        }

        const fileBuffer = await downloadObjectFn(access.storageRef);
        const { match } = verifySha256ConstantTime(fileBuffer, access.document.sha256Hash);

        if (!match) {
          console.error(
            `[VaultTrail Vault] SHA-256 integrity mismatch detected for document ${access.document.id}`
          );
          await recordAuditFn({
            actorId: req.auth.userId,
            actorRole: req.user.role,
            action: 'DOCUMENT_INTEGRITY_FAILED',
            resourceType: 'document',
            resourceId: access.document.id,
            status: 'FAILURE',
            ipAddress: req.ip || null,
          });
          return res.status(500).json({
            status: 'error',
            message: 'Document integrity verification failed.',
          });
        }

        await recordAuditFn({
          actorId: req.auth.userId,
          actorRole: req.user.role,
          action: 'DOCUMENT_DOWNLOADED',
          resourceType: 'document',
          resourceId: access.document.id,
          status: 'SUCCESS',
          ipAddress: req.ip || null,
        });

        res.setHeader('Content-Type', access.document.mimeType);
        res.setHeader('Content-Length', String(fileBuffer.length));
        res.setHeader('X-Content-Type-Options', 'nosniff');
        res.setHeader(
          'Content-Disposition',
          buildSafeAttachmentHeader(access.document.originalFilename)
        );
        res.setHeader('X-VaultTrail-SHA256', access.document.sha256Hash);

        return res.status(200).send(fileBuffer);
      } catch (err) {
        if (err?.status === 503 || err?.status === 502) {
          return res.status(err.status).json({
            status: 'error',
            message: err.message,
          });
        }
        return next(err);
      }
    }
  );

  return router;
}
