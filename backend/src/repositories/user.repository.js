import { getPool } from '../config/db.js';

export const MAX_FAILED_LOGIN_ATTEMPTS = 5;
export const LOCKOUT_DURATION_MS = 15 * 60 * 1000;

/**
 * Inserts a new user with the least-privilege default role ('Employee').
 * Uses parameterized SQL and never selects or returns password_hash.
 */
export async function createEmployeeUser({ fullName, email, passwordHash }, poolOverride = null) {
  const pool = poolOverride || getPool();
  const queryText = `
    INSERT INTO public.users (full_name, email, password_hash, role)
    VALUES ($1, $2, $3, 'Employee')
    RETURNING id, email, full_name, role, is_active, created_at
  `;

  const result = await pool.query(queryText, [fullName, email, passwordHash]);
  const row = result.rows[0];

  return {
    id: row.id,
    email: row.email,
    fullName: row.full_name,
    role: row.role,
    isActive: row.is_active,
    createdAt: row.created_at,
  };
}

/**
 * Fetches authentication credentials and lockout state for login verification only.
 * Never pass the returned passwordHash directly to HTTP responses.
 */
export async function findUserAuthByEmail(email, poolOverride = null) {
  const pool = poolOverride || getPool();
  const result = await pool.query(
    `SELECT id, email, full_name, password_hash, role, is_active, failed_login_attempts, locked_until
     FROM public.users
     WHERE email = $1
     LIMIT 1`,
    [email]
  );

  if (result.rows.length === 0) {
    return null;
  }

  const row = result.rows[0];
  return {
    id: row.id,
    email: row.email,
    fullName: row.full_name,
    passwordHash: row.password_hash,
    role: row.role,
    isActive: row.is_active,
    failedLoginAttempts: row.failed_login_attempts,
    lockedUntil: row.locked_until,
  };
}

/**
 * Fetches non-sensitive profile metadata for an authenticated user.
 */
export async function findPublicUserById(userId, poolOverride = null) {
  const pool = poolOverride || getPool();
  const result = await pool.query(
    `SELECT id, email, full_name, role, is_active, last_login_at, created_at
     FROM public.users
     WHERE id = $1
     LIMIT 1`,
    [userId]
  );

  if (result.rows.length === 0) {
    return null;
  }

  const row = result.rows[0];
  return {
    id: row.id,
    email: row.email,
    fullName: row.full_name,
    role: row.role,
    isActive: row.is_active,
    lastLoginAt: row.last_login_at,
    createdAt: row.created_at,
  };
}

/**
 * Atomically increments failed login attempts and locks the account for 15 minutes
 * once the 5-attempt threshold is reached.
 */
export async function recordFailedLoginAttempt(
  userId,
  {
    maxAttempts = MAX_FAILED_LOGIN_ATTEMPTS,
    lockoutMs = LOCKOUT_DURATION_MS,
  } = {},
  poolOverride = null
) {
  const pool = poolOverride || getPool();
  const result = await pool.query(
    `UPDATE public.users
     SET
       failed_login_attempts = CASE
         WHEN locked_until IS NOT NULL AND locked_until <= NOW() THEN 1
         ELSE failed_login_attempts + 1
       END,
       locked_until = CASE
         WHEN (
           CASE
             WHEN locked_until IS NOT NULL AND locked_until <= NOW() THEN 1
             ELSE failed_login_attempts + 1
           END
         ) >= $2
         THEN NOW() + ($3 * INTERVAL '1 millisecond')
         ELSE NULL
       END
     WHERE id = $1
     RETURNING failed_login_attempts, locked_until`,
    [userId, maxAttempts, lockoutMs]
  );

  if (result.rows.length === 0) {
    return null;
  }

  const row = result.rows[0];
  return {
    failedLoginAttempts: row.failed_login_attempts,
    lockedUntil: row.locked_until,
  };
}

/**
 * Resets lockout counters and updates last_login_at after successful authentication.
 */
export async function resetLoginFailuresAndMarkLogin(userId, poolOverride = null) {
  const pool = poolOverride || getPool();
  await pool.query(
    `UPDATE public.users
     SET failed_login_attempts = 0,
         locked_until = NULL,
         last_login_at = NOW()
     WHERE id = $1`,
    [userId]
  );
}

/**
 * Lists non-sensitive user profiles for Admin management.
 * Never selects or returns password_hash.
 */
export async function listPublicUsers(poolOverride = null) {
  const pool = poolOverride || getPool();
  const result = await pool.query(
    `SELECT id, email, full_name, role, is_active, last_login_at, created_at
     FROM public.users
     ORDER BY created_at ASC`
  );

  return result.rows.map((row) => ({
    id: row.id,
    email: row.email,
    fullName: row.full_name,
    role: row.role,
    isActive: row.is_active,
    lastLoginAt: row.last_login_at,
    createdAt: row.created_at,
  }));
}

/**
 * Updates a user's RBAC role via parameterized SQL.
 */
export async function updateUserRole(userId, role, poolOverride = null) {
  const pool = poolOverride || getPool();
  const result = await pool.query(
    `UPDATE public.users
     SET role = $2
     WHERE id = $1
     RETURNING id, email, full_name, role, is_active, last_login_at, created_at`,
    [userId, role]
  );

  if (result.rows.length === 0) {
    return null;
  }

  const row = result.rows[0];
  return {
    id: row.id,
    email: row.email,
    fullName: row.full_name,
    role: row.role,
    isActive: row.is_active,
    lastLoginAt: row.last_login_at,
    createdAt: row.created_at,
  };
}

/**
 * Updates whether a user account is active via parameterized SQL.
 */
export async function updateUserActiveStatus(userId, isActive, poolOverride = null) {
  const pool = poolOverride || getPool();
  const result = await pool.query(
    `UPDATE public.users
     SET is_active = $2
     WHERE id = $1
     RETURNING id, email, full_name, role, is_active, last_login_at, created_at`,
    [userId, isActive]
  );

  if (result.rows.length === 0) {
    return null;
  }

  const row = result.rows[0];
  return {
    id: row.id,
    email: row.email,
    fullName: row.full_name,
    role: row.role,
    isActive: row.is_active,
    lastLoginAt: row.last_login_at,
    createdAt: row.created_at,
  };
}
