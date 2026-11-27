import path from 'node:path';
import { pathToFileURL } from 'node:url';
import '../config/env.js';
import { closePool, getPool } from '../config/db.js';
import { promptHidden, promptText } from '../utils/cliPrompt.js';
import { hashPassword } from '../utils/password.js';
import { normalizeEmail, registerSchema } from '../validators/auth.validator.js';

const emailValidator = registerSchema.shape.email;
const passwordValidator = registerSchema.shape.password;

/**
 * Resets the password for an existing Admin account locally via CLI.
 * Enforces password validation, bcrypt cost >= 12, parameterized SQL,
 * lockout reset, and immediate revocation of all existing sessions.
 */
export async function resetAdminPassword({
  poolOverride = null,
  hashPasswordFn = hashPassword,
  readInputsFn = null,
} = {}) {
  const inputs = readInputsFn
    ? await readInputsFn()
    : {
        email: await promptText('Existing Admin Email: '),
        password: await promptHidden('New Admin Password (min 12 chars, <=72 bytes): '),
        confirmPassword: await promptHidden('Confirm New Admin Password: '),
      };

  const parsedEmail = emailValidator.safeParse(inputs.email);
  if (!parsedEmail.success) {
    const err = new Error(parsedEmail.error.issues.map((i) => i.message).join(' '));
    err.code = 'VALIDATION_ERROR';
    throw err;
  }

  if (inputs.password !== inputs.confirmPassword) {
    const err = new Error('Passwords do not match.');
    err.code = 'PASSWORD_MISMATCH';
    throw err;
  }

  const parsedPassword = passwordValidator.safeParse(inputs.password);
  if (!parsedPassword.success) {
    const err = new Error(parsedPassword.error.issues.map((i) => i.message).join(' '));
    err.code = 'VALIDATION_ERROR';
    throw err;
  }

  const normalizedEmail = normalizeEmail(parsedEmail.data);
  const passwordHash = await hashPasswordFn(parsedPassword.data);

  const pool = poolOverride || getPool();
  const client = await pool.connect();

  try {
    await client.query('BEGIN');

    const updateRes = await client.query(
      `UPDATE public.users
       SET password_hash = $2,
           failed_login_attempts = 0,
           locked_until = NULL
       WHERE email = $1
         AND role = 'Admin'
       RETURNING id, email, role, is_active`,
      [normalizedEmail, passwordHash]
    );

    if (updateRes.rows.length === 0) {
      await client.query('ROLLBACK');
      const err = new Error('No Admin account found for the specified email.');
      err.code = 'ADMIN_NOT_FOUND';
      throw err;
    }

    const admin = updateRes.rows[0];

    const revokeRes = await client.query(
      `UPDATE public.user_sessions
       SET revoked_at = NOW()
       WHERE user_id = $1
         AND revoked_at IS NULL
       RETURNING id`,
      [admin.id]
    );

    await client.query('COMMIT');

    return {
      id: admin.id,
      email: admin.email,
      role: admin.role,
      isActive: admin.is_active,
      revokedSessionsCount: revokeRes.rows.length,
    };
  } catch (err) {
    try {
      await client.query('ROLLBACK');
    } catch {
      // Ignore rollback failure when transaction already ended.
    }
    throw err;
  } finally {
    client.release();
  }
}

export function isDirectCliExecution(argv1, moduleUrl = import.meta.url) {
  return Boolean(argv1) && pathToFileURL(path.resolve(argv1)).href === moduleUrl;
}

if (isDirectCliExecution(process.argv[1])) {
  resetAdminPassword()
    .then((result) => {
      console.log('[VaultTrail Admin Reset] Password updated successfully:', {
        id: result.id,
        email: result.email,
        role: result.role,
        revokedSessionsCount: result.revokedSessionsCount,
      });
    })
    .catch((err) => {
      console.error(
        '[VaultTrail Admin Reset] Failed:',
        err?.code || 'RESET_ERROR',
        err?.message
      );
      process.exitCode = 1;
    })
    .finally(async () => {
      await closePool();
    });
}
