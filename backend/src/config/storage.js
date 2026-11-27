import { createClient } from '@supabase/supabase-js';

export const DEFAULT_STORAGE_BUCKET = 'vault-private';

export function isValidSupabaseServiceKey(key) {
  if (typeof key !== 'string') return false;
  const trimmed = key.trim();
  if (trimmed.length < 32 || /\s/.test(trimmed)) {
    return false;
  }
  if (/your-supabase|service-role-key-here|<|>/i.test(trimmed)) {
    return false;
  }
  // Legacy Supabase service_role JWT (3-part Compact JWS) or modern sb_secret_ key
  const isCompactJws = /^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(trimmed);
  const isSbSecret = /^sb_secret_[A-Za-z0-9_-]{20,}$/.test(trimmed);
  return isCompactJws || isSbSecret;
}

/**
 * Reads and validates server-only Supabase Storage configuration from environment variables.
 * Never exposes service-role credentials.
 */
export function getStorageConfig() {
  const url = process.env.SUPABASE_URL?.trim();
  const serviceRoleKey = process.env.SUPABASE_SERVICE_ROLE_KEY?.trim();
  const bucket = process.env.SUPABASE_STORAGE_BUCKET?.trim() || DEFAULT_STORAGE_BUCKET;

  if (!url || !serviceRoleKey) {
    const err = new Error('Private document storage is not configured.');
    err.code = 'STORAGE_CONFIG_INVALID';
    err.status = 503;
    throw err;
  }

  let parsedUrl;
  try {
    parsedUrl = new URL(url);
  } catch {
    const err = new Error('Private document storage URL is invalid.');
    err.code = 'STORAGE_CONFIG_INVALID';
    err.status = 503;
    throw err;
  }

  if (/your-project-id|<|>/i.test(url)) {
    const err = new Error('Private document storage URL contains a placeholder value.');
    err.code = 'STORAGE_CONFIG_INVALID';
    err.status = 503;
    throw err;
  }

  if (parsedUrl.protocol !== 'https:' && process.env.NODE_ENV === 'production') {
    const err = new Error('Supabase Storage URL must use HTTPS in production.');
    err.code = 'STORAGE_CONFIG_INVALID';
    err.status = 503;
    throw err;
  }

  if (!isValidSupabaseServiceKey(serviceRoleKey)) {
    const err = new Error('Private document storage credentials are invalid or incomplete.');
    err.code = 'STORAGE_CONFIG_INVALID';
    err.status = 503;
    throw err;
  }

  return { url, serviceRoleKey, bucket };
}

let cachedClient = null;
let cachedKey = '';

function getSupabaseAdminClient() {
  const { url, serviceRoleKey } = getStorageConfig();
  const cacheKey = `${url}:${serviceRoleKey.length}`;

  if (cachedClient && cachedKey === cacheKey) {
    return cachedClient;
  }

  cachedClient = createClient(url, serviceRoleKey, {
    auth: {
      persistSession: false,
      autoRefreshToken: false,
      detectSessionInUrl: false,
    },
  });
  cachedKey = cacheKey;
  return cachedClient;
}

/**
 * Uploads a buffer into the private Supabase Storage bucket.
 */
export async function uploadPrivateObject({ bucket, objectPath, buffer, mimeType }) {
  const targetBucket = bucket || getStorageConfig().bucket;
  const client = getSupabaseAdminClient();

  const { error } = await client.storage.from(targetBucket).upload(objectPath, buffer, {
    contentType: mimeType,
    upsert: false,
  });

  if (error) {
    const err = new Error('Failed to store document in private vault.');
    err.code = 'STORAGE_UPLOAD_FAILED';
    err.status = 502;
    throw err;
  }

  return { bucket: targetBucket, objectPath };
}

/**
 * Downloads file bytes from the private Supabase Storage bucket via service-role authentication.
 */
export async function downloadPrivateObject({ bucket, objectPath }) {
  const targetBucket = bucket || getStorageConfig().bucket;
  const client = getSupabaseAdminClient();

  const { data, error } = await client.storage.from(targetBucket).download(objectPath);

  if (error || !data) {
    const err = new Error('Failed to retrieve document from private vault.');
    err.code = 'STORAGE_DOWNLOAD_FAILED';
    err.status = 502;
    throw err;
  }

  const arrayBuffer = await data.arrayBuffer();
  return Buffer.from(arrayBuffer);
}

/**
 * Removes an object from private storage (used for rollback when metadata persistence fails).
 */
export async function removePrivateObject({ bucket, objectPath }) {
  const targetBucket = bucket || getStorageConfig().bucket;
  const client = getSupabaseAdminClient();

  const { error } = await client.storage.from(targetBucket).remove([objectPath]);
  if (error) {
    const err = new Error('Failed to roll back private storage object.');
    err.code = 'STORAGE_CLEANUP_FAILED';
    throw err;
  }
}
