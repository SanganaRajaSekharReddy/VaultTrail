import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { computeSqlChecksum, listMigrationFiles, runMigrations } from '../src/db/migrate.js';
import { isDirectCliExecution, verifyDatabaseSchema } from '../src/db/verifySchema.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const migrationsDir = path.resolve(__dirname, '../migrations');

test('SQL migrations exist in version-controlled order and contain non-destructive transactions', () => {
  const files = listMigrationFiles(migrationsDir);
  assert.deepEqual(files, [
    '001_create_vaulttrail_schema.sql',
    '002_security_rls_and_privileges.sql',
    '003_create_user_sessions.sql',
  ]);

  for (const file of files) {
    const sql = fs.readFileSync(path.join(migrationsDir, file), 'utf8');
    assert.match(sql, /^\s*--[\s\S]*?\bBEGIN;/m, `${file} must open a transaction`);
    assert.match(sql, /\bCOMMIT;\s*$/m, `${file} must commit its transaction`);
    assert.equal(/\bDROP\s+TABLE\b/i.test(sql), false, `${file} must avoid DROP TABLE`);
    assert.equal(/\bTRUNCATE\b/i.test(sql), false, `${file} must avoid TRUNCATE`);
    assert.equal(/\bDELETE\s+FROM\b/i.test(sql), false, `${file} must avoid DELETE FROM`);
  }
});

test('001_create_vaulttrail_schema.sql defines all 5 required tables, roles, hashes, and append-only audit protection', () => {
  const sql = fs.readFileSync(
    path.join(migrationsDir, '001_create_vaulttrail_schema.sql'),
    'utf8'
  );

  for (const table of [
    'public.users',
    'public.documents',
    'public.document_permissions',
    'public.sharing_links',
    'public.audit_logs',
  ]) {
    assert.ok(sql.includes(`CREATE TABLE IF NOT EXISTS ${table}`), `Missing ${table}`);
  }

  for (const role of ["'Admin'", "'Manager'", "'Employee'", "'Auditor'"]) {
    assert.ok(sql.includes(role), `Missing role ${role}`);
  }

  assert.ok(sql.includes('UUID PRIMARY KEY DEFAULT gen_random_uuid()'));
  assert.ok(sql.includes('password_hash TEXT NOT NULL'));
  assert.ok(sql.includes('sha256_hash CHAR(64) NOT NULL'));
  assert.ok(sql.includes('storage_bucket TEXT NOT NULL'));
  assert.ok(sql.includes('storage_object_path TEXT NOT NULL UNIQUE'));
  assert.ok(sql.includes('token_hash CHAR(64) NOT NULL UNIQUE'));
  assert.ok(sql.includes('expires_at TIMESTAMPTZ NOT NULL'));
  assert.ok(sql.includes('is_revoked BOOLEAN NOT NULL DEFAULT FALSE'));
  assert.ok(sql.includes('previous_hash CHAR(64) NOT NULL'));
  assert.ok(sql.includes('entry_hash CHAR(64) NOT NULL UNIQUE'));
  assert.ok(sql.includes('BEFORE UPDATE OR DELETE ON public.audit_logs'));
});

test('002_security_rls_and_privileges.sql enables RLS and revokes PUBLIC keyword without quoting it as a role', () => {
  const sql = fs.readFileSync(
    path.join(migrationsDir, '002_security_rls_and_privileges.sql'),
    'utf8'
  );

  for (const table of [
    'public.users',
    'public.documents',
    'public.document_permissions',
    'public.sharing_links',
    'public.audit_logs',
  ]) {
    assert.ok(sql.includes(`ALTER TABLE ${table} ENABLE ROW LEVEL SECURITY`));
    assert.ok(sql.includes(`REVOKE ALL ON TABLE ${table} FROM PUBLIC;`));
    assert.ok(sql.includes(`REVOKE ALL ON TABLE ${table} FROM %I`));
  }

  // Regression guard: PUBLIC must never be passed into format('%I', target_role)
  assert.equal(/ARRAY\[[^\]]*'PUBLIC'[^\]]*\]/.test(sql), false);
  assert.ok(sql.includes("ARRAY['anon', 'authenticated']"));
  assert.ok(sql.includes('ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON TABLES FROM PUBLIC;'));
});

test('runMigrations applies pending migrations once, skips matching checksums, and rejects tampered SQL', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vaulttrail-mig-'));
  const m1Path = path.join(tmpDir, '001_init.sql');
  fs.writeFileSync(m1Path, 'BEGIN;\nSELECT 1;\nCOMMIT;\n', 'utf8');

  const appliedRows = [];

  const mockPool = {
    async connect() {
      return {
        async query(sql, params) {
          if (sql.includes('SELECT filename, checksum_sha256 FROM public.schema_migrations')) {
            return { rows: [...appliedRows] };
          }
          if (sql.includes('INSERT INTO public.schema_migrations')) {
            appliedRows.push({ filename: params[0], checksum_sha256: params[1] });
          }
          return { rows: [] };
        },
        release() {},
      };
    },
  };

  try {
    const first = await runMigrations({ poolOverride: mockPool, migrationsDir: tmpDir });
    assert.deepEqual(first.applied, ['001_init.sql']);
    assert.deepEqual(first.skipped, []);
    assert.equal(appliedRows[0].checksum_sha256, computeSqlChecksum('BEGIN;\nSELECT 1;\nCOMMIT;\n'));

    const second = await runMigrations({ poolOverride: mockPool, migrationsDir: tmpDir });
    assert.deepEqual(second.applied, []);
    assert.deepEqual(second.skipped, ['001_init.sql']);

    fs.writeFileSync(m1Path, 'BEGIN;\nSELECT 2;\nCOMMIT;\n', 'utf8');
    await assert.rejects(
      () => runMigrations({ poolOverride: mockPool, migrationsDir: tmpDir }),
      /Checksum mismatch/
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('runMigrations rolls back cleanly when a migration fails', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vaulttrail-mig-err-'));
  fs.writeFileSync(path.join(tmpDir, '001_broken.sql'), 'BEGIN;\nINVALID SQL;\nCOMMIT;\n', 'utf8');

  const executed = [];
  const mockPool = {
    async connect() {
      return {
        async query(sql) {
          executed.push(sql);
          if (sql.includes('INVALID SQL')) {
            const err = new Error('syntax error');
            err.code = '42601';
            throw err;
          }
          if (sql.includes('SELECT filename, checksum_sha256')) {
            return { rows: [] };
          }
          return { rows: [] };
        },
        release() {},
      };
    },
  };

  try {
    await assert.rejects(
      () => runMigrations({ poolOverride: mockPool, migrationsDir: tmpDir }),
      (err) => err.code === '42601'
    );
    assert.ok(executed.includes('ROLLBACK'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('verifySchema CLI entrypoint resolves Windows paths reliably via pathToFileURL', () => {
  const verifyPath = path.resolve(__dirname, '../src/db/verifySchema.js');
  const expectedUrl = pathToFileURL(verifyPath).href;

  assert.equal(isDirectCliExecution(verifyPath, expectedUrl), true);
  assert.equal(isDirectCliExecution('', expectedUrl), false);
  assert.equal(isDirectCliExecution(path.resolve(__dirname, '../src/app.js'), expectedUrl), false);
});

test('verifyDatabaseSchema passes when all tables have RLS, append-only trigger exists, and anon is denied', async () => {
  const mockPool = {
    async connect() {
      return {
        async query(sql) {
          if (sql.includes('FROM pg_tables')) {
            return {
              rows: [
                { tablename: 'audit_logs', rowsecurity: true },
                { tablename: 'document_permissions', rowsecurity: true },
                { tablename: 'documents', rowsecurity: true },
                { tablename: 'schema_migrations', rowsecurity: true },
                { tablename: 'sharing_links', rowsecurity: true },
                { tablename: 'user_sessions', rowsecurity: true },
                { tablename: 'users', rowsecurity: true },
              ],
            };
          }
          if (sql.includes('FROM pg_constraint')) {
            return { rows: [{ conname: 'users_pkey' }] };
          }
          if (sql.includes('FROM pg_indexes')) {
            return { rows: [{ indexname: 'idx_users_role' }] };
          }
          if (sql.includes('FROM pg_trigger')) {
            return { rows: [{ tgname: 'trg_audit_logs_append_only', table_name: 'audit_logs' }] };
          }
          if (sql.includes('SELECT 1 FROM public.')) {
            const err = new Error('permission denied');
            err.code = '42501';
            throw err;
          }
          return { rows: [] };
        },
        release() {},
      };
    },
  };

  const summary = await verifyDatabaseSchema(mockPool);
  assert.equal(summary.tables.length, 7);
  assert.equal(summary.anonDeniedTables.length, 6);
});

test('verifyDatabaseSchema fails when RLS is disabled or anon access is allowed', async () => {
  const rlsOffPool = {
    async connect() {
      return {
        async query(sql) {
          if (sql.includes('FROM pg_tables')) {
            return {
              rows: [
                { tablename: 'audit_logs', rowsecurity: false },
                { tablename: 'document_permissions', rowsecurity: true },
                { tablename: 'documents', rowsecurity: true },
                { tablename: 'schema_migrations', rowsecurity: true },
                { tablename: 'sharing_links', rowsecurity: true },
                { tablename: 'user_sessions', rowsecurity: true },
                { tablename: 'users', rowsecurity: true },
              ],
            };
          }
          if (sql.includes('FROM pg_trigger')) {
            return { rows: [{ tgname: 'trg_audit_logs_append_only', table_name: 'audit_logs' }] };
          }
          if (sql.includes('SELECT 1 FROM public.')) {
            const err = new Error('permission denied');
            err.code = '42501';
            throw err;
          }
          return { rows: [] };
        },
        release() {},
      };
    },
  };

  await assert.rejects(() => verifyDatabaseSchema(rlsOffPool), /RLS not enabled on: audit_logs/);
});
