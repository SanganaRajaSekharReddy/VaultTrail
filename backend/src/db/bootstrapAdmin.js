import path from 'node:path';
import { pathToFileURL } from 'node:url';
import '../config/env.js';
import { closePool, getPool } from '../config/db.js';
import { promptHidden, promptText } from '../utils/cliPrompt.js';
import { hashPassword } from '../utils/password.js';
import { normalizeEmail, registerSchema } from '../validators/auth.validator.js';

const ADMIN_BOOTSTRAP_LOCK_ID = 90421001;

/**
 * Bootstraps the very first Admin account in PostgreSQL without hardcoded credentials.
 * Uses an advisory transaction lock and refuses to run if any Admin account already exists.
 */
export async function bootstrapFirstAdmin({
  poolOverride = null,
  hashPasswordFn = hashPassword,
  readInputsFn = null,
} = {}) {
  const pool = poolOverride || getPool();
  const client = await pool.connect();

  try {
    await client.query('BEGIN');
    await client.query('SELECT pg_advisory_xact_lock($1)', [ADMIN_BOOTSTRAP_LOCK_ID]);

    const adminCheck = await client.query(
      "SELECT COUNT(*)::int AS admin_count FROM public.users WHERE role = 'Admin'"
    );
    const adminCount = adminCheck.rows[0]?.admin_count ?? 0;

    if (adminCount > 0) {
      await client.query('ROLLBACK');
      const err = new Error('An Admin account already exists. Bootstrap aborted.');
      err.code = 'ADMIN_ALREADY_EXISTS';
      throw err;
    }

    const inputs = readInputsFn
      ? await readInputsFn()
      : {
          fullName: await promptText('Admin Full Name: '),
          email: await promptText('Admin Email: '),
          password: await promptHidden('Admin Password (min 12 chars, <=72 bytes): '),
          confirmPassword: await promptHidden('Confirm Admin Password: '),
        };

    if (inputs.confirmPassword !== undefined && inputs.password !== inputs.confirmPassword) {
      await client.query('ROLLBACK');
      const err = new Error('Passwords do not match.');
      err.code = 'PASSWORD_MISMATCH';
      throw err;
    }

    const parsed = registerSchema.safeParse({
      fullName: inputs.fullName,
      email: inputs.email,
      password: inputs.password,
    });

    if (!parsed.success) {
      await client.query('ROLLBACK');
      const err = new Error(parsed.error.issues.map((i) => i.message).join(' '));
      err.code = 'VALIDATION_ERROR';
      throw err;
    }

    const normalizedEmail = normalizeEmail(parsed.data.email);
    const passwordHash = await hashPasswordFn(parsed.data.password);

    const insertRes = await client.query(
      `INSERT INTO public.users (full_name, email, password_hash, role)
       VALUES ($1, $2, $3, 'Admin')
       RETURNING id, email, full_name, role, is_active, created_at`,
      [parsed.data.fullName, normalizedEmail, passwordHash]
    );

    await client.query('COMMIT');

    const row = insertRes.rows[0];
    return {
      id: row.id,
      email: row.email,
      fullName: row.full_name,
      role: row.role,
      isActive: row.is_active,
      createdAt: row.created_at,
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

const isDirectCli =
  Boolean(process.argv[1]) &&
  pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url;

if (isDirectCli) {
  bootstrapFirstAdmin()
    .then((admin) => {
      console.log('[VaultTrail Bootstrap] First Admin account created:', {
        id: admin.id,
        email: admin.email,
        role: admin.role,
        createdAt: admin.createdAt,
      });
    })
    .catch((err) => {
      console.error(
        '[VaultTrail Bootstrap] Failed:',
        err?.code || 'BOOTSTRAP_ERROR',
        err?.message
      );
      process.exitCode = 1;
    })
    .finally(async () => {
      await closePool();
    });
}
