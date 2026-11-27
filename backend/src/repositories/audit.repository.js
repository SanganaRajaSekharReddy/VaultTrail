import { getPool } from '../config/db.js';
import { computeAuditEntryHash, GENESIS_HASH } from '../utils/auditHash.js';

const AUDIT_CHAIN_LOCK_ID = 90421099;

function mapAuditRow(row) {
  return {
    id: row.id,
    sequenceNo: Number(row.sequence_no),
    actorId: row.actor_id,
    actorRole: row.actor_role,
    action: row.action,
    resourceType: row.resource_type,
    resourceId: row.resource_id,
    status: row.status,
    ipAddress: row.ip_address,
    userAgent: row.user_agent,
    metadata: row.metadata || {},
    previousHash: row.previous_hash,
    entryHash: row.entry_hash,
    createdAt: row.created_at instanceof Date ? row.created_at.toISOString() : row.created_at,
  };
}

/**
 * Appends a tamper-evident SHA-256 hash-chained record into public.audit_logs
 * using an advisory transaction lock to prevent concurrent chain forks.
 */
export async function appendAuditLog(
  {
    actorId = null,
    actorRole = null,
    action,
    resourceType,
    resourceId = null,
    status,
    ipAddress = null,
    userAgent = null,
    metadata = {},
    createdAt = new Date(),
  },
  poolOverride = null
) {
  const pool = poolOverride || getPool();
  const client = await pool.connect();

  try {
    await client.query('BEGIN');
    await client.query('SELECT pg_advisory_xact_lock($1)', [AUDIT_CHAIN_LOCK_ID]);

    const prevRes = await client.query(
      'SELECT entry_hash FROM public.audit_logs ORDER BY sequence_no DESC LIMIT 1'
    );
    const previousHash = prevRes.rows[0]?.entry_hash || GENESIS_HASH;
    const createdAtIso =
      createdAt instanceof Date ? createdAt.toISOString() : new Date(createdAt).toISOString();

    const entryHash = computeAuditEntryHash({
      previousHash,
      createdAt: createdAtIso,
      actorId,
      actorRole,
      action,
      resourceType,
      resourceId,
      status,
      metadata,
    });

    const insertRes = await client.query(
      `INSERT INTO public.audit_logs (
         actor_id,
         actor_role,
         action,
         resource_type,
         resource_id,
         status,
         ip_address,
         user_agent,
         metadata,
         previous_hash,
         entry_hash,
         created_at
       )
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb, $10, $11, $12::timestamptz)
       RETURNING id, sequence_no, actor_id, actor_role, action, resource_type, resource_id,
                 status, ip_address, user_agent, metadata, previous_hash, entry_hash, created_at`,
      [
        actorId,
        actorRole,
        action,
        resourceType,
        resourceId,
        status,
        ipAddress,
        userAgent,
        JSON.stringify(metadata || {}),
        previousHash,
        entryHash,
        createdAtIso,
      ]
    );

    await client.query('COMMIT');
    return mapAuditRow(insertRes.rows[0]);
  } catch (err) {
    try {
      await client.query('ROLLBACK');
    } catch {
      // Ignore rollback failure when transaction already closed.
    }
    throw err;
  } finally {
    client.release();
  }
}

/**
 * Lists audit logs newest-first with optional parameterized filtering.
 */
export async function listAuditLogs(
  { limit = 50, offset = 0, action = '', status = '' } = {},
  poolOverride = null
) {
  const pool = poolOverride || getPool();
  const safeLimit = Math.min(Math.max(Number(limit) || 50, 1), 200);
  const safeOffset = Math.max(Number(offset) || 0, 0);

  const conditions = [];
  const params = [];

  if (typeof action === 'string' && action.trim()) {
    params.push(action.trim());
    conditions.push(`action = $${params.length}`);
  }

  if (typeof status === 'string' && ['SUCCESS', 'DENIED', 'FAILURE'].includes(status.trim())) {
    params.push(status.trim());
    conditions.push(`status = $${params.length}`);
  }

  const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';
  params.push(safeLimit, safeOffset);

  const result = await pool.query(
    `SELECT id, sequence_no, actor_id, actor_role, action, resource_type, resource_id,
            status, ip_address, user_agent, metadata, previous_hash, entry_hash, created_at
     FROM public.audit_logs
     ${whereClause}
     ORDER BY sequence_no DESC
     LIMIT $${params.length - 1} OFFSET $${params.length}`,
    params
  );

  return result.rows.map(mapAuditRow);
}

/**
 * Fetches the full audit ledger in ascending sequence_no order for chain verification.
 */
export async function listAllAuditLogsOrdered(poolOverride = null) {
  const pool = poolOverride || getPool();
  const result = await pool.query(
    `SELECT id, sequence_no, actor_id, actor_role, action, resource_type, resource_id,
            status, ip_address, user_agent, metadata, previous_hash, entry_hash, created_at
     FROM public.audit_logs
     ORDER BY sequence_no ASC`
  );
  return result.rows.map(mapAuditRow);
}
