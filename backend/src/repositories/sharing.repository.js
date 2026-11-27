import crypto from 'node:crypto';
import { getPool } from '../config/db.js';

export function hashShareToken(rawToken) {
  return crypto.createHash('sha256').update(String(rawToken || ''), 'utf8').digest('hex');
}

export function generateRawShareToken() {
  return crypto.randomBytes(32).toString('hex');
}

function mapPermissionRow(row) {
  return {
    id: row.id,
    documentId: row.document_id,
    userId: row.user_id,
    userEmail: row.user_email || null,
    userName: row.user_name || null,
    userRole: row.user_role || null,
    permissionLevel: row.permission_level,
    grantedBy: row.granted_by,
    expiresAt: row.expires_at,
    revokedAt: row.revoked_at,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function mapShareLinkRow(row) {
  return {
    id: row.id,
    documentId: row.document_id,
    createdBy: row.created_by,
    label: row.label,
    expiresAt: row.expires_at,
    isRevoked: row.is_revoked,
    revokedAt: row.revoked_at,
    revokedBy: row.revoked_by,
    maxAccessCount: row.max_access_count,
    accessCount: row.access_count,
    lastAccessedAt: row.last_accessed_at,
    createdAt: row.created_at,
  };
}

/**
 * Grants or updates an explicit document permission for a user.
 */
export async function upsertDocumentPermission(
  { documentId, userId, permissionLevel, grantedBy, expiresAt = null },
  poolOverride = null
) {
  const pool = poolOverride || getPool();
  const result = await pool.query(
    `INSERT INTO public.document_permissions (
       document_id,
       user_id,
       permission_level,
       granted_by,
       expires_at,
       revoked_at
     )
     VALUES ($1, $2, $3, $4, $5, NULL)
     ON CONFLICT (document_id, user_id)
     DO UPDATE SET
       permission_level = EXCLUDED.permission_level,
       granted_by = EXCLUDED.granted_by,
       expires_at = EXCLUDED.expires_at,
       revoked_at = NULL,
       updated_at = NOW()
     RETURNING id, document_id, user_id, permission_level, granted_by, expires_at, revoked_at, created_at, updated_at`,
    [documentId, userId, permissionLevel, grantedBy, expiresAt]
  );

  return mapPermissionRow(result.rows[0]);
}

/**
 * Lists all permission grants for a document joined with target user profiles.
 */
export async function listDocumentPermissions(documentId, poolOverride = null) {
  const pool = poolOverride || getPool();
  const result = await pool.query(
    `SELECT dp.id, dp.document_id, dp.user_id, dp.permission_level, dp.granted_by,
            dp.expires_at, dp.revoked_at, dp.created_at, dp.updated_at,
            u.email AS user_email, u.full_name AS user_name, u.role AS user_role
     FROM public.document_permissions dp
     JOIN public.users u ON u.id = dp.user_id
     WHERE dp.document_id = $1
     ORDER BY dp.created_at DESC`,
    [documentId]
  );

  return result.rows.map(mapPermissionRow);
}

/**
 * Revokes a user's explicit document permission immediately.
 */
export async function revokeDocumentPermission({ documentId, targetUserId }, poolOverride = null) {
  const pool = poolOverride || getPool();
  const result = await pool.query(
    `UPDATE public.document_permissions
     SET revoked_at = NOW()
     WHERE document_id = $1
       AND user_id = $2
       AND revoked_at IS NULL
     RETURNING id, document_id, user_id, permission_level, granted_by, expires_at, revoked_at, created_at, updated_at`,
    [documentId, targetUserId]
  );

  if (result.rows.length === 0) {
    return null;
  }

  return mapPermissionRow(result.rows[0]);
}

/**
 * Stores a SHA-256 hashed sharing link (never storing plaintext token).
 */
export async function createSharingLinkRecord(
  { documentId, createdBy, tokenHash, label = null, expiresAt, maxAccessCount = null },
  poolOverride = null
) {
  const pool = poolOverride || getPool();
  const result = await pool.query(
    `INSERT INTO public.sharing_links (
       document_id,
       created_by,
       token_hash,
       label,
       expires_at,
       max_access_count
     )
     VALUES ($1, $2, $3, $4, $5, $6)
     RETURNING id, document_id, created_by, label, expires_at, is_revoked, revoked_at,
               revoked_by, max_access_count, access_count, last_accessed_at, created_at`,
    [documentId, createdBy, tokenHash, label, expiresAt, maxAccessCount]
  );

  return mapShareLinkRow(result.rows[0]);
}

/**
 * Lists sharing links for a document (omitting token_hash).
 */
export async function listSharingLinksForDocument(documentId, poolOverride = null) {
  const pool = poolOverride || getPool();
  const result = await pool.query(
    `SELECT id, document_id, created_by, label, expires_at, is_revoked, revoked_at,
            revoked_by, max_access_count, access_count, last_accessed_at, created_at
     FROM public.sharing_links
     WHERE document_id = $1
     ORDER BY created_at DESC`,
    [documentId]
  );

  return result.rows.map(mapShareLinkRow);
}

/**
 * Immediately revokes an active sharing link.
 */
export async function revokeSharingLink({ linkId, documentId, revokedBy }, poolOverride = null) {
  const pool = poolOverride || getPool();
  const result = await pool.query(
    `UPDATE public.sharing_links
     SET is_revoked = TRUE,
         revoked_at = NOW(),
         revoked_by = $3
     WHERE id = $1
       AND document_id = $2
       AND is_revoked = FALSE
     RETURNING id, document_id, created_by, label, expires_at, is_revoked, revoked_at,
               revoked_by, max_access_count, access_count, last_accessed_at, created_at`,
    [linkId, documentId, revokedBy]
  );

  if (result.rows.length === 0) {
    return null;
  }

  return mapShareLinkRow(result.rows[0]);
}

/**
 * Looks up sharing link metadata + linked document without consuming an access count.
 */
export async function findShareLinkAccessByTokenHash(tokenHash, poolOverride = null) {
  const pool = poolOverride || getPool();
  const result = await pool.query(
    `SELECT sl.id AS link_id, sl.document_id, sl.label, sl.expires_at, sl.is_revoked,
            sl.revoked_at, sl.max_access_count, sl.access_count,
            d.title, d.original_filename, d.mime_type, d.size_bytes, d.sha256_hash,
            d.storage_bucket, d.storage_object_path, d.is_archived
     FROM public.sharing_links sl
     JOIN public.documents d ON d.id = sl.document_id
     WHERE sl.token_hash = $1
     LIMIT 1`,
    [tokenHash]
  );

  if (result.rows.length === 0) {
    return { status: 'NOT_FOUND', record: null };
  }

  const row = result.rows[0];
  if (row.is_archived) {
    return { status: 'NOT_FOUND', record: null };
  }
  if (row.is_revoked) {
    return { status: 'REVOKED', linkId: row.link_id, documentId: row.document_id, record: null };
  }
  if (new Date(row.expires_at) <= new Date()) {
    return { status: 'EXPIRED', linkId: row.link_id, documentId: row.document_id, record: null };
  }
  if (row.max_access_count !== null && row.access_count >= row.max_access_count) {
    return {
      status: 'MAX_ACCESS_REACHED',
      linkId: row.link_id,
      documentId: row.document_id,
      record: null,
    };
  }

  return {
    status: 'VALID',
    record: {
      linkId: row.link_id,
      documentId: row.document_id,
      label: row.label,
      expiresAt: row.expires_at,
      maxAccessCount: row.max_access_count,
      accessCount: row.access_count,
      document: {
        id: row.document_id,
        title: row.title,
        originalFilename: row.original_filename,
        mimeType: row.mime_type,
        sizeBytes: Number(row.size_bytes),
        sha256Hash: row.sha256_hash,
      },
      storageRef: {
        bucket: row.storage_bucket,
        objectPath: row.storage_object_path,
      },
    },
  };
}

/**
 * Atomically increments access_count for a valid, non-revoked, unexpired share link.
 */
export async function consumeValidSharingLinkByTokenHash(tokenHash, poolOverride = null) {
  const pool = poolOverride || getPool();
  const updateRes = await pool.query(
    `UPDATE public.sharing_links
     SET access_count = access_count + 1,
         last_accessed_at = NOW()
     WHERE token_hash = $1
       AND is_revoked = FALSE
       AND expires_at > NOW()
       AND (max_access_count IS NULL OR access_count < max_access_count)
     RETURNING id`,
    [tokenHash]
  );

  if (updateRes.rows.length === 0) {
    return findShareLinkAccessByTokenHash(tokenHash, poolOverride);
  }

  const linkId = updateRes.rows[0].id;
  const docRes = await pool.query(
    `SELECT sl.id AS link_id, sl.document_id, sl.label, sl.expires_at,
            sl.max_access_count, sl.access_count,
            d.title, d.original_filename, d.mime_type, d.size_bytes, d.sha256_hash,
            d.storage_bucket, d.storage_object_path, d.is_archived
     FROM public.sharing_links sl
     JOIN public.documents d ON d.id = sl.document_id
     WHERE sl.id = $1
     LIMIT 1`,
    [linkId]
  );

  if (docRes.rows.length === 0 || docRes.rows[0].is_archived) {
    return { status: 'NOT_FOUND', record: null };
  }

  const row = docRes.rows[0];
  return {
    status: 'VALID',
    record: {
      linkId: row.link_id,
      documentId: row.document_id,
      label: row.label,
      expiresAt: row.expires_at,
      maxAccessCount: row.max_access_count,
      accessCount: row.access_count,
      document: {
        id: row.document_id,
        title: row.title,
        originalFilename: row.original_filename,
        mimeType: row.mime_type,
        sizeBytes: Number(row.size_bytes),
        sha256Hash: row.sha256_hash,
      },
      storageRef: {
        bucket: row.storage_bucket,
        objectPath: row.storage_object_path,
      },
    },
  };
}
