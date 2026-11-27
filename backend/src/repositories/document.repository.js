import { getPool } from '../config/db.js';

function mapPublicDocument(row) {
  return {
    id: row.id,
    ownerId: row.owner_id,
    ownerName: row.owner_name || null,
    ownerEmail: row.owner_email || null,
    title: row.title,
    originalFilename: row.original_filename,
    mimeType: row.mime_type,
    sizeBytes: Number(row.size_bytes),
    sha256Hash: row.sha256_hash,
    isArchived: row.is_archived,
    ...(row.permission_level ? { permissionLevel: row.permission_level } : {}),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

/**
 * Inserts validated document metadata into PostgreSQL via parameterized SQL.
 */
export async function createDocumentRecord(
  {
    ownerId,
    title,
    originalFilename,
    mimeType,
    sizeBytes,
    sha256Hash,
    storageBucket,
    storageObjectPath,
  },
  poolOverride = null
) {
  const pool = poolOverride || getPool();
  const result = await pool.query(
    `INSERT INTO public.documents (
       owner_id,
       title,
       original_filename,
       mime_type,
       size_bytes,
       sha256_hash,
       storage_bucket,
       storage_object_path
     )
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
     RETURNING id, owner_id, title, original_filename, mime_type, size_bytes, sha256_hash, is_archived, created_at, updated_at`,
    [
      ownerId,
      title,
      originalFilename,
      mimeType,
      sizeBytes,
      sha256Hash,
      storageBucket,
      storageObjectPath,
    ]
  );

  return mapPublicDocument(result.rows[0]);
}

/**
 * Lists non-archived documents visible to the authenticated user.
 * Admins view all active vault documents; Managers and Employees view
 * documents they own or hold an active explicit document_permissions grant for.
 */
export async function listAccessibleDocuments({ userId, role }, poolOverride = null) {
  const pool = poolOverride || getPool();

  if (role === 'Admin') {
    const result = await pool.query(
      `SELECT d.id, d.owner_id, u.full_name AS owner_name, u.email AS owner_email,
              d.title, d.original_filename, d.mime_type, d.size_bytes,
              d.sha256_hash, d.is_archived, d.created_at, d.updated_at
       FROM public.documents d
       JOIN public.users u ON u.id = d.owner_id
       WHERE d.is_archived = FALSE
       ORDER BY d.created_at DESC`
    );
    return result.rows.map(mapPublicDocument);
  }

  const result = await pool.query(
    `SELECT DISTINCT d.id, d.owner_id, u.full_name AS owner_name, u.email AS owner_email,
            d.title, d.original_filename, d.mime_type, d.size_bytes,
            d.sha256_hash, d.is_archived, d.created_at, d.updated_at
     FROM public.documents d
     JOIN public.users u ON u.id = d.owner_id
     LEFT JOIN public.document_permissions dp
       ON dp.document_id = d.id
      AND dp.user_id = $1
      AND dp.revoked_at IS NULL
      AND (dp.expires_at IS NULL OR dp.expires_at > NOW())
     WHERE d.is_archived = FALSE
       AND (d.owner_id = $1 OR dp.id IS NOT NULL)
     ORDER BY d.created_at DESC`,
    [userId]
  );

  return result.rows.map(mapPublicDocument);
}

/**
 * Fetches a single document and determines whether the requesting user is authorized
 * (owner, explicit active permission, or Admin). Keeps internal storage references
 * strictly for backend download operations.
 */
export async function findDocumentAccessRecord(
  documentId,
  { userId, role },
  poolOverride = null
) {
  const pool = poolOverride || getPool();
  const result = await pool.query(
    `SELECT d.id, d.owner_id, u.full_name AS owner_name, u.email AS owner_email,
            d.title, d.original_filename, d.mime_type, d.size_bytes,
            d.sha256_hash, d.storage_bucket, d.storage_object_path,
            d.is_archived, d.created_at, d.updated_at,
            (
              SELECT dp.permission_level
              FROM public.document_permissions dp
              WHERE dp.document_id = d.id
                AND dp.user_id = $2
                AND dp.revoked_at IS NULL
                AND (dp.expires_at IS NULL OR dp.expires_at > NOW())
              LIMIT 1
            ) AS permission_level
     FROM public.documents d
     JOIN public.users u ON u.id = d.owner_id
     WHERE d.id = $1
       AND d.is_archived = FALSE
     LIMIT 1`,
    [documentId, userId]
  );

  if (result.rows.length === 0) {
    return null;
  }

  const row = result.rows[0];
  const authorized =
    role === 'Admin' || row.owner_id === userId || Boolean(row.permission_level);

  return {
    authorized,
    document: mapPublicDocument(row),
    storageRef: {
      bucket: row.storage_bucket,
      objectPath: row.storage_object_path,
    },
  };
}
