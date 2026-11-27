import assert from 'node:assert/strict';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { isDirectCliExecution, resetAdminPassword } from '../src/db/resetAdminPassword.js';
import { verifyPassword } from '../src/utils/password.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

test('resetAdminPassword hashes with bcrypt >=12, uses parameterized SQL for Admin only, clears lockout, and revokes sessions', async () => {
  const queries = [];
  const newPassword = 'SyntheticNewAdmin#Pass2026!';

  const mockPool = {
    async connect() {
      return {
        async query(sql, params) {
          queries.push({ sql, params });
          if (sql.includes('UPDATE public.users')) {
            return {
              rows: [
                {
                  id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
                  email: params[0],
                  role: 'Admin',
                  is_active: true,
                },
              ],
            };
          }
          if (sql.includes('UPDATE public.user_sessions')) {
            return {
              rows: [{ id: 'sess-1' }, { id: 'sess-2' }],
            };
          }
          return { rows: [] };
        },
        release() {},
      };
    },
  };

  const result = await resetAdminPassword({
    poolOverride: mockPool,
    readInputsFn: async () => ({
      email: '  Admin.Reset@Example.COM  ',
      password: newPassword,
      confirmPassword: newPassword,
    }),
  });

  assert.equal(result.email, 'admin.reset@example.com');
  assert.equal(result.role, 'Admin');
  assert.equal(result.revokedSessionsCount, 2);
  assert.equal('password' in result, false);
  assert.equal('passwordHash' in result, false);
  assert.equal('password_hash' in result, false);

  const userUpdate = queries.find((q) => q.sql.includes('UPDATE public.users'));
  assert.ok(userUpdate);
  assert.ok(userUpdate.sql.includes("AND role = 'Admin'"));
  assert.ok(userUpdate.sql.includes('failed_login_attempts = 0'));
  assert.ok(userUpdate.sql.includes('locked_until = NULL'));
  assert.equal(userUpdate.params[0], 'admin.reset@example.com');
  assert.match(userUpdate.params[1], /^\$2[aby]\$12\$/);
  assert.equal(await verifyPassword(newPassword, userUpdate.params[1]), true);

  const sessionRevoke = queries.find((q) => q.sql.includes('UPDATE public.user_sessions'));
  assert.ok(sessionRevoke);
  assert.ok(sessionRevoke.sql.includes('SET revoked_at = NOW()'));
  assert.equal(sessionRevoke.params[0], 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa');

  assert.equal(queries[0].sql, 'BEGIN');
  assert.equal(queries[queries.length - 1].sql, 'COMMIT');
});

test('resetAdminPassword rejects mismatched confirmation, short password, >72-byte password, and invalid email before querying DB', async () => {
  let connected = false;
  const mockPool = {
    async connect() {
      connected = true;
      return { async query() {}, release() {} };
    },
  };

  await assert.rejects(
    () =>
      resetAdminPassword({
        poolOverride: mockPool,
        readInputsFn: async () => ({
          email: 'admin@example.com',
          password: 'SyntheticAdmin#Password2026!',
          confirmPassword: 'DifferentAdmin#Password2026!',
        }),
      }),
    (err) => err.code === 'PASSWORD_MISMATCH'
  );

  await assert.rejects(
    () =>
      resetAdminPassword({
        poolOverride: mockPool,
        readInputsFn: async () => ({
          email: 'not-an-email',
          password: 'SyntheticAdmin#Password2026!',
          confirmPassword: 'SyntheticAdmin#Password2026!',
        }),
      }),
    (err) => err.code === 'VALIDATION_ERROR'
  );

  await assert.rejects(
    () =>
      resetAdminPassword({
        poolOverride: mockPool,
        readInputsFn: async () => ({
          email: 'admin@example.com',
          password: 'short-pass',
          confirmPassword: 'short-pass',
        }),
      }),
    (err) => err.code === 'VALIDATION_ERROR'
  );

  // 40 2-byte UTF-8 chars = 80 bytes (> 72-byte bcrypt limit)
  const over72Bytes = 'é'.repeat(40);
  await assert.rejects(
    () =>
      resetAdminPassword({
        poolOverride: mockPool,
        readInputsFn: async () => ({
          email: 'admin@example.com',
          password: over72Bytes,
          confirmPassword: over72Bytes,
        }),
      }),
    (err) => err.code === 'VALIDATION_ERROR'
  );

  assert.equal(connected, false);
});

test('resetAdminPassword refuses missing or non-Admin accounts and rolls back without modifying or creating accounts', async () => {
  const executedSql = [];
  const mockPool = {
    async connect() {
      return {
        async query(sql) {
          executedSql.push(sql);
          if (sql.includes('UPDATE public.users')) {
            return { rows: [] };
          }
          return { rows: [] };
        },
        release() {},
      };
    },
  };

  await assert.rejects(
    () =>
      resetAdminPassword({
        poolOverride: mockPool,
        readInputsFn: async () => ({
          email: 'employee.notadmin@example.com',
          password: 'SyntheticAdmin#Password2026!',
          confirmPassword: 'SyntheticAdmin#Password2026!',
        }),
      }),
    (err) => err.code === 'ADMIN_NOT_FOUND'
  );

  assert.equal(executedSql.some((s) => s.includes('INSERT INTO')), false);
  assert.equal(executedSql.some((s) => s.includes('DELETE FROM')), false);
  assert.ok(executedSql.includes('ROLLBACK'));
});

test('resetAdminPassword CLI entrypoint resolves Windows paths reliably', () => {
  const cliPath = path.resolve(__dirname, '../src/db/resetAdminPassword.js');
  assert.equal(isDirectCliExecution(cliPath, pathToFileURL(cliPath).href), true);
  assert.equal(isDirectCliExecution('', pathToFileURL(cliPath).href), false);
});
