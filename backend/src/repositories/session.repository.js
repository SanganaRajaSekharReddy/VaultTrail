import { getPool } from '../config/db.js';

/**
 * Inserts a new server-side session record for revocable JWT tracking.
 */
export async function createSession(
  { userId, expiresAt, ipAddress = null, userAgent = null },
  poolOverride = null
) {
  const pool = poolOverride || getPool();
  const result = await pool.query(
    `INSERT INTO public.user_sessions (user_id, expires_at, ip_address, user_agent)
     VALUES ($1, $2, $3, $4)
     RETURNING id, user_id, expires_at, created_at`,
    [userId, expiresAt, ipAddress, userAgent]
  );

  const row = result.rows[0];
  return {
    id: row.id,
    userId: row.user_id,
    expiresAt: row.expires_at,
    createdAt: row.created_at,
  };
}

/**
 * Looks up a session only if it has not been revoked or expired.
 */
export async function findActiveSessionById(sessionId, poolOverride = null) {
  const pool = poolOverride || getPool();
  const result = await pool.query(
    `SELECT id, user_id, expires_at, created_at
     FROM public.user_sessions
     WHERE id = $1
       AND revoked_at IS NULL
       AND expires_at > NOW()
     LIMIT 1`,
    [sessionId]
  );

  if (result.rows.length === 0) {
    return null;
  }

  const row = result.rows[0];
  return {
    id: row.id,
    userId: row.user_id,
    expiresAt: row.expires_at,
    createdAt: row.created_at,
  };
}

/**
 * Immediately revokes an active session on logout or security invalidation.
 */
export async function revokeSessionById(sessionId, poolOverride = null) {
  const pool = poolOverride || getPool();
  const result = await pool.query(
    `UPDATE public.user_sessions
     SET revoked_at = NOW()
     WHERE id = $1
       AND revoked_at IS NULL
     RETURNING id, revoked_at`,
    [sessionId]
  );

  return result.rows.length > 0;
}

/**
 * Immediately revokes all active sessions belonging to a user (e.g. account deactivation).
 */
export async function revokeAllUserSessions(userId, poolOverride = null) {
  const pool = poolOverride || getPool();
  const result = await pool.query(
    `UPDATE public.user_sessions
     SET revoked_at = NOW()
     WHERE user_id = $1
       AND revoked_at IS NULL
     RETURNING id`,
    [userId]
  );

  return result.rows.length;
}
