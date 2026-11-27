import path from 'node:path';
import { pathToFileURL } from 'node:url';
import '../config/env.js';
import { closePool, getPool } from '../config/db.js';

const EXPECTED_TABLES = [
  'users',
  'documents',
  'document_permissions',
  'sharing_links',
  'audit_logs',
  'user_sessions',
  'schema_migrations',
];

const SENSITIVE_TABLES = [
  'users',
  'documents',
  'document_permissions',
  'sharing_links',
  'audit_logs',
  'user_sessions',
];

/**
 * Verifies applied tables, RLS status, append-only trigger, indexes,
 * and anonymous role denial on the connected PostgreSQL database.
 */
export async function verifyDatabaseSchema(poolOverride = null) {
  const pool = poolOverride || getPool();
  const client = await pool.connect();

  try {
    const tablesRes = await client.query(
      `SELECT tablename, rowsecurity
       FROM pg_tables
       WHERE schemaname = 'public'
         AND tablename = ANY($1::text[])
       ORDER BY tablename`,
      [EXPECTED_TABLES]
    );

    const foundMap = new Map(tablesRes.rows.map((r) => [r.tablename, r.rowsecurity]));
    const missingTables = EXPECTED_TABLES.filter((t) => !foundMap.has(t));
    const rlsDisabled = EXPECTED_TABLES.filter((t) => foundMap.get(t) !== true);

    const constraintsRes = await client.query(
      `SELECT conname, conrelid::regclass::text AS table_name, contype
       FROM pg_constraint
       WHERE connamespace = 'public'::regnamespace
       ORDER BY table_name, conname`
    );

    const indexesRes = await client.query(
      `SELECT tablename, indexname
       FROM pg_indexes
       WHERE schemaname = 'public'
       ORDER BY tablename, indexname`
    );

    const triggersRes = await client.query(
      `SELECT t.tgname, c.relname AS table_name
       FROM pg_trigger t
       JOIN pg_class c ON c.oid = t.tgrelid
       WHERE NOT t.tgisinternal
         AND c.relnamespace = 'public'::regnamespace
       ORDER BY table_name, t.tgname`
    );

    const hasAppendOnlyTrigger = triggersRes.rows.some(
      (t) => t.tgname === 'trg_audit_logs_append_only' && t.table_name === 'audit_logs'
    );

    // Verify anonymous role is denied access to every sensitive table
    const anonDeniedTables = [];
    for (const table of SENSITIVE_TABLES) {
      await client.query('BEGIN');
      try {
        await client.query('SET LOCAL ROLE anon');
        await client.query(`SELECT 1 FROM public.${table} LIMIT 1`);
      } catch (err) {
        if (err.code === '42501') {
          anonDeniedTables.push(table);
        } else {
          throw err;
        }
      } finally {
        await client.query('ROLLBACK');
      }
    }

    const anonAllowedTables = SENSITIVE_TABLES.filter((t) => !anonDeniedTables.includes(t));

    if (missingTables.length > 0) {
      throw new Error(`Missing tables: ${missingTables.join(', ')}`);
    }
    if (rlsDisabled.length > 0) {
      throw new Error(`RLS not enabled on: ${rlsDisabled.join(', ')}`);
    }
    if (!hasAppendOnlyTrigger) {
      throw new Error('Missing append-only trigger trg_audit_logs_append_only on public.audit_logs');
    }
    if (anonAllowedTables.length > 0) {
      throw new Error(
        `Anonymous role (anon) was NOT denied access to: ${anonAllowedTables.join(', ')}`
      );
    }

    return {
      tables: tablesRes.rows,
      constraintCount: constraintsRes.rows.length,
      indexCount: indexesRes.rows.length,
      triggers: triggersRes.rows,
      anonDeniedTables,
    };
  } finally {
    client.release();
  }
}

/**
 * Resolves whether this module was executed directly as a CLI script
 * across Windows, macOS, and Linux path formats.
 */
export function isDirectCliExecution(argv1, moduleUrl = import.meta.url) {
  return Boolean(argv1) && pathToFileURL(path.resolve(argv1)).href === moduleUrl;
}

if (isDirectCliExecution(process.argv[1])) {
  verifyDatabaseSchema()
    .then((summary) => {
      console.log('[VaultTrail Verify] Schema check passed:');
      console.log(JSON.stringify(summary, null, 2));
    })
    .catch((err) => {
      console.error('[VaultTrail Verify] Failed:', err?.code || 'VERIFY_ERROR', err?.message);
      process.exitCode = 1;
    })
    .finally(async () => {
      await closePool();
    });
}
