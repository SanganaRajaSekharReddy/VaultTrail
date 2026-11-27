import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import '../config/env.js';
import { closePool, getPool } from '../config/db.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const defaultMigrationsDir = path.resolve(__dirname, '../../migrations');

/**
 * Computes SHA-256 hex digest of a migration file to detect post-apply edits.
 */
export function computeSqlChecksum(sql) {
  return crypto.createHash('sha256').update(sql, 'utf8').digest('hex');
}

/**
 * Lists sorted `.sql` migration filenames in a migrations directory.
 */
export function listMigrationFiles(migrationsDir = defaultMigrationsDir) {
  if (!fs.existsSync(migrationsDir)) {
    return [];
  }

  return fs
    .readdirSync(migrationsDir)
    .filter((file) => file.endsWith('.sql'))
    .sort((a, b) => a.localeCompare(b));
}

/**
 * Applies pending SQL migrations in deterministic filename order.
 * Tracks applied migrations and SHA-256 checksums in `public.schema_migrations`.
 */
export async function runMigrations({
  poolOverride = null,
  migrationsDir = defaultMigrationsDir,
} = {}) {
  const pool = poolOverride || getPool();
  const files = listMigrationFiles(migrationsDir);
  const client = await pool.connect();
  const applied = [];
  const skipped = [];

  try {
    await client.query(`
      CREATE TABLE IF NOT EXISTS public.schema_migrations (
        id SERIAL PRIMARY KEY,
        filename TEXT NOT NULL UNIQUE,
        checksum_sha256 CHAR(64) NOT NULL,
        applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
    `);

    const existingRes = await client.query(
      'SELECT filename, checksum_sha256 FROM public.schema_migrations ORDER BY id ASC'
    );
    const existingMap = new Map(
      existingRes.rows.map((row) => [row.filename, row.checksum_sha256])
    );

    for (const filename of files) {
      const fullPath = path.join(migrationsDir, filename);
      const sql = fs.readFileSync(fullPath, 'utf8');
      const checksum = computeSqlChecksum(sql);

      if (existingMap.has(filename)) {
        const recordedChecksum = existingMap.get(filename);
        if (recordedChecksum !== checksum) {
          throw new Error(
            `Checksum mismatch for already-applied migration "${filename}". Refusing to continue.`
          );
        }
        skipped.push(filename);
        continue;
      }

      try {
        await client.query(sql);
        await client.query(
          'INSERT INTO public.schema_migrations (filename, checksum_sha256) VALUES ($1, $2)',
          [filename, checksum]
        );
        applied.push(filename);
      } catch (err) {
        try {
          await client.query('ROLLBACK');
        } catch {
          // Ignore rollback failure if no transaction is active.
        }
        throw err;
      }
    }

    return { applied, skipped };
  } finally {
    client.release();
  }
}

const isDirectExecution =
  process.argv[1] && pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url;

if (isDirectExecution) {
  runMigrations()
    .then(({ applied, skipped }) => {
      console.log('[VaultTrail Migrate] Applied:', applied);
      console.log('[VaultTrail Migrate] Already applied:', skipped);
    })
    .catch((err) => {
      console.error('[VaultTrail Migrate] Failed:', err?.code || 'MIGRATION_ERROR', err?.message);
      process.exitCode = 1;
    })
    .finally(async () => {
      await closePool();
    });
}
