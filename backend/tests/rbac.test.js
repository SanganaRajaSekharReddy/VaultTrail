import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import test from 'node:test';
import { createApp } from '../src/app.js';
import { getPermissionsForRole, hasPermission, ROLES } from '../src/config/rbac.js';
import { bootstrapFirstAdmin } from '../src/db/bootstrapAdmin.js';
import {
  findActiveSessionById,
  revokeAllUserSessions,
  revokeSessionById,
} from '../src/repositories/session.repository.js';
import { ACCESS_TOKEN_COOKIE, CSRF_TOKEN_COOKIE } from '../src/utils/cookies.js';
import { hashPassword } from '../src/utils/password.js';

async function withServer(app, fn) {
  const server = app.listen(0);
  await new Promise((resolve) => server.once('listening', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    await fn(baseUrl);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

function parseSetCookies(res) {
  const raw = res.headers.getSetCookie ? res.headers.getSetCookie() : [];
  const parsed = new Map();
  for (const header of raw) {
    const [pair] = header.split(';').map((s) => s.trim());
    const eqIdx = pair.indexOf('=');
    parsed.set(pair.slice(0, eqIdx), pair.slice(eqIdx + 1));
  }
  return parsed;
}

function createMultiUserRbacStore(initialUsers) {
  const usersById = new Map(initialUsers.map((u) => [u.id, { ...u }]));
  const sessions = new Map();

  return {
    usersById,
    sessions,
    deps: {
      findUserByEmailFn: async (email) => {
        for (const u of usersById.values()) {
          if (u.email === email) return { ...u };
        }
        return null;
      },
      findUserByIdFn: async (id) => {
        const u = usersById.get(id);
        if (!u) return null;
        return {
          id: u.id,
          email: u.email,
          fullName: u.fullName,
          role: u.role,
          isActive: u.isActive,
          lastLoginAt: u.lastLoginAt || null,
          createdAt: u.createdAt,
        };
      },
      listUsersFn: async () =>
        [...usersById.values()].map((u) => ({
          id: u.id,
          email: u.email,
          fullName: u.fullName,
          role: u.role,
          isActive: u.isActive,
          lastLoginAt: u.lastLoginAt || null,
          createdAt: u.createdAt,
        })),
      updateUserRoleFn: async (userId, role) => {
        const u = usersById.get(userId);
        if (!u) return null;
        u.role = role;
        return {
          id: u.id,
          email: u.email,
          fullName: u.fullName,
          role: u.role,
          isActive: u.isActive,
          lastLoginAt: u.lastLoginAt || null,
          createdAt: u.createdAt,
        };
      },
      updateUserStatusFn: async (userId, isActive) => {
        const u = usersById.get(userId);
        if (!u) return null;
        u.isActive = isActive;
        return {
          id: u.id,
          email: u.email,
          fullName: u.fullName,
          role: u.role,
          isActive: u.isActive,
          lastLoginAt: u.lastLoginAt || null,
          createdAt: u.createdAt,
        };
      },
      recordFailedLoginFn: async () => ({ failedLoginAttempts: 1, lockedUntil: null }),
      resetLoginFailuresFn: async (userId) => {
        const u = usersById.get(userId);
        if (u) u.lastLoginAt = new Date().toISOString();
      },
      createSessionFn: async ({ userId, expiresAt }) => {
        const id = crypto.randomUUID();
        const session = {
          id,
          userId,
          expiresAt: expiresAt.toISOString(),
          revokedAt: null,
        };
        sessions.set(id, session);
        return session;
      },
      findSessionFn: async (sessionId) => {
        const s = sessions.get(sessionId);
        if (!s || s.revokedAt || new Date(s.expiresAt) <= new Date()) return null;
        return s;
      },
      revokeSessionFn: async (sessionId) => {
        const s = sessions.get(sessionId);
        if (!s || s.revokedAt) return false;
        s.revokedAt = new Date().toISOString();
        return true;
      },
      revokeAllUserSessionsFn: async (userId) => {
        let count = 0;
        for (const s of sessions.values()) {
          if (s.userId === userId && !s.revokedAt) {
            s.revokedAt = new Date().toISOString();
            count += 1;
          }
        }
        return count;
      },
    },
  };
}

async function loginAs(baseUrl, email, password) {
  const res = await fetch(`${baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, password }),
  });
  assert.equal(res.status, 200);
  const cookies = parseSetCookies(res);
  const accessToken = cookies.get(ACCESS_TOKEN_COOKIE);
  const csrfToken = cookies.get(CSRF_TOKEN_COOKIE);
  const cookieHeader = `${ACCESS_TOKEN_COOKIE}=${accessToken}; ${CSRF_TOKEN_COOKIE}=${csrfToken}`;
  return { cookieHeader, csrfToken };
}

test('RBAC permission model denies unknown roles by default and isolates privileges across all 4 roles', () => {
  assert.deepEqual(ROLES, ['Admin', 'Manager', 'Employee', 'Auditor']);
  assert.deepEqual(getPermissionsForRole('SuperAdmin'), []);
  assert.equal(hasPermission(null, 'users:list'), false);
  assert.equal(hasPermission('Employee', 'users:list'), false);
  assert.equal(hasPermission('Manager', 'audit:read'), false);
  assert.equal(hasPermission('Auditor', 'documents:upload'), false);
  assert.equal(hasPermission('Auditor', 'audit:verify'), true);
  assert.equal(hasPermission('Manager', 'documents:approve'), true);
  assert.equal(hasPermission('Admin', 'users:manage_role'), true);
});

test('Protected RBAC and Admin endpoints return 401 when unauthenticated', async () => {
  const store = createMultiUserRbacStore([]);
  const app = createApp(store.deps);

  await withServer(app, async (baseUrl) => {
    const endpoints = [
      ['GET', '/api/rbac/permissions'],
      ['GET', '/api/rbac/manager/overview'],
      ['GET', '/api/rbac/audit/overview'],
      ['GET', '/api/admin/users'],
      ['PATCH', '/api/admin/users/11111111-1111-4111-8111-111111111111/role'],
      ['PATCH', '/api/admin/users/11111111-1111-4111-8111-111111111111/status'],
    ];

    for (const [method, endpoint] of endpoints) {
      const res = await fetch(`${baseUrl}${endpoint}`, { method });
      assert.equal(res.status, 401, `${method} ${endpoint} must return 401`);
    }
  });
});

test('Role enforcement returns 403 for unauthorized roles and 200 for authorized roles', async () => {
  const password = 'SyntheticRbac#Password2026!';
  const passwordHash = await hashPassword(password);

  const adminId = '11111111-1111-4111-8111-111111111111';
  const managerId = '22222222-2222-4222-8222-222222222222';
  const employeeId = '33333333-3333-4333-8333-333333333333';
  const auditorId = '44444444-4444-4444-8444-444444444444';

  const store = createMultiUserRbacStore([
    { id: adminId, email: 'admin.synth@example.com', fullName: 'Admin Synth', role: 'Admin', passwordHash, isActive: true, createdAt: '2026-11-26T00:00:00Z' },
    { id: managerId, email: 'manager.synth@example.com', fullName: 'Manager Synth', role: 'Manager', passwordHash, isActive: true, createdAt: '2026-11-26T00:00:00Z' },
    { id: employeeId, email: 'employee.synth@example.com', fullName: 'Employee Synth', role: 'Employee', passwordHash, isActive: true, createdAt: '2026-11-26T00:00:00Z' },
    { id: auditorId, email: 'auditor.synth@example.com', fullName: 'Auditor Synth', role: 'Auditor', passwordHash, isActive: true, createdAt: '2026-11-26T00:00:00Z' },
  ]);
  const app = createApp(store.deps);

  await withServer(app, async (baseUrl) => {
    const adminSession = await loginAs(baseUrl, 'admin.synth@example.com', password);
    const managerSession = await loginAs(baseUrl, 'manager.synth@example.com', password);
    const employeeSession = await loginAs(baseUrl, 'employee.synth@example.com', password);
    const auditorSession = await loginAs(baseUrl, 'auditor.synth@example.com', password);

    // Employee, Manager, and Auditor must be denied Admin routes (403)
    for (const s of [managerSession, employeeSession, auditorSession]) {
      const listRes = await fetch(`${baseUrl}/api/admin/users`, {
        headers: { Cookie: s.cookieHeader },
      });
      assert.equal(listRes.status, 403);

      const escRes = await fetch(`${baseUrl}/api/admin/users/${employeeId}/role`, {
        method: 'PATCH',
        headers: {
          Cookie: s.cookieHeader,
          'X-CSRF-Token': s.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ role: 'Admin' }),
      });
      assert.equal(escRes.status, 403);
    }

    // Manager governance route: Admin & Manager = 200; Employee & Auditor = 403
    assert.equal((await fetch(`${baseUrl}/api/rbac/manager/overview`, { headers: { Cookie: adminSession.cookieHeader } })).status, 200);
    assert.equal((await fetch(`${baseUrl}/api/rbac/manager/overview`, { headers: { Cookie: managerSession.cookieHeader } })).status, 200);
    assert.equal((await fetch(`${baseUrl}/api/rbac/manager/overview`, { headers: { Cookie: employeeSession.cookieHeader } })).status, 403);
    assert.equal((await fetch(`${baseUrl}/api/rbac/manager/overview`, { headers: { Cookie: auditorSession.cookieHeader } })).status, 403);

    // Auditor integrity route: Admin & Auditor = 200; Manager & Employee = 403
    assert.equal((await fetch(`${baseUrl}/api/rbac/audit/overview`, { headers: { Cookie: adminSession.cookieHeader } })).status, 200);
    assert.equal((await fetch(`${baseUrl}/api/rbac/audit/overview`, { headers: { Cookie: auditorSession.cookieHeader } })).status, 200);
    assert.equal((await fetch(`${baseUrl}/api/rbac/audit/overview`, { headers: { Cookie: managerSession.cookieHeader } })).status, 403);
    assert.equal((await fetch(`${baseUrl}/api/rbac/audit/overview`, { headers: { Cookie: employeeSession.cookieHeader } })).status, 403);
  });
});

test('Admin user management blocks self-modification (403), enforces CSRF (403), updates roles, and revokes sessions on deactivation', async () => {
  const password = 'SyntheticAdmin#Password2026!';
  const passwordHash = await hashPassword(password);

  const adminId = '11111111-1111-4111-8111-111111111111';
  const employeeId = '33333333-3333-4333-8333-333333333333';

  const store = createMultiUserRbacStore([
    { id: adminId, email: 'admin.only@example.com', fullName: 'Primary Admin', role: 'Admin', passwordHash, isActive: true, createdAt: '2026-11-26T00:00:00Z' },
    { id: employeeId, email: 'emp.target@example.com', fullName: 'Target Employee', role: 'Employee', passwordHash, isActive: true, createdAt: '2026-11-26T00:00:00Z' },
  ]);
  const app = createApp(store.deps);

  await withServer(app, async (baseUrl) => {
    const adminSession = await loginAs(baseUrl, 'admin.only@example.com', password);
    const empSession = await loginAs(baseUrl, 'emp.target@example.com', password);

    // Phase 2D session persistence check across multiple protected calls
    const me1 = await fetch(`${baseUrl}/api/auth/me`, { headers: { Cookie: empSession.cookieHeader } });
    const perm1 = await fetch(`${baseUrl}/api/rbac/permissions`, { headers: { Cookie: empSession.cookieHeader } });
    assert.equal(me1.status, 200);
    assert.equal(perm1.status, 200);

    // Admin self-role and self-status modification must be blocked (403)
    const selfRoleRes = await fetch(`${baseUrl}/api/admin/users/${adminId}/role`, {
      method: 'PATCH',
      headers: {
        Cookie: adminSession.cookieHeader,
        'X-CSRF-Token': adminSession.csrfToken,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ role: 'Auditor' }),
    });
    assert.equal(selfRoleRes.status, 403);

    const selfStatusRes = await fetch(`${baseUrl}/api/admin/users/${adminId}/status`, {
      method: 'PATCH',
      headers: {
        Cookie: adminSession.cookieHeader,
        'X-CSRF-Token': adminSession.csrfToken,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ isActive: false }),
    });
    assert.equal(selfStatusRes.status, 403);

    // Missing CSRF token on Admin PATCH must return 403
    const noCsrfRes = await fetch(`${baseUrl}/api/admin/users/${employeeId}/role`, {
      method: 'PATCH',
      headers: {
        Cookie: adminSession.cookieHeader,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ role: 'Auditor' }),
    });
    assert.equal(noCsrfRes.status, 403);

    // Valid Admin role assignment succeeds (200)
    const roleRes = await fetch(`${baseUrl}/api/admin/users/${employeeId}/role`, {
      method: 'PATCH',
      headers: {
        Cookie: adminSession.cookieHeader,
        'X-CSRF-Token': adminSession.csrfToken,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ role: 'Auditor' }),
    });
    const roleBody = await roleRes.json();
    assert.equal(roleRes.status, 200);
    assert.equal(roleBody.user.role, 'Auditor');

    // Admin deactivation revokes employee's active sessions immediately
    const deactivateRes = await fetch(`${baseUrl}/api/admin/users/${employeeId}/status`, {
      method: 'PATCH',
      headers: {
        Cookie: adminSession.cookieHeader,
        'X-CSRF-Token': adminSession.csrfToken,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ isActive: false }),
    });
    assert.equal(deactivateRes.status, 200);

    const deactivatedMe = await fetch(`${baseUrl}/api/auth/me`, {
      headers: { Cookie: empSession.cookieHeader },
    });
    assert.equal(deactivatedMe.status, 401);

    // Admin logout revokes admin server session immediately
    const logoutRes = await fetch(`${baseUrl}/api/auth/logout`, {
      method: 'POST',
      headers: {
        Cookie: adminSession.cookieHeader,
        'X-CSRF-Token': adminSession.csrfToken,
      },
    });
    assert.equal(logoutRes.status, 200);

    const replayAdmin = await fetch(`${baseUrl}/api/admin/users`, {
      headers: { Cookie: adminSession.cookieHeader },
    });
    assert.equal(replayAdmin.status, 401);
  });
});

test('bootstrapFirstAdmin creates the first Admin with bcrypt cost >= 12 and refuses if an Admin already exists', async () => {
  let adminCount = 0;
  let insertedParams = null;

  const mockPool = {
    async connect() {
      return {
        async query(sql, params) {
          if (sql.includes('COUNT(*)::int AS admin_count')) {
            return { rows: [{ admin_count: adminCount }] };
          }
          if (sql.includes('INSERT INTO public.users')) {
            insertedParams = params;
            adminCount = 1;
            return {
              rows: [
                {
                  id: '99999999-9999-4999-8999-999999999999',
                  email: params[1],
                  full_name: params[0],
                  role: 'Admin',
                  is_active: true,
                  created_at: '2026-11-26T18:00:00.000Z',
                },
              ],
            };
          }
          return { rows: [] };
        },
        release() {},
      };
    },
  };

  const created = await bootstrapFirstAdmin({
    poolOverride: mockPool,
    readInputsFn: async () => ({
      fullName: 'Bootstrap Admin',
      email: '  Bootstrap.Admin@Example.COM ',
      password: 'SyntheticBootstrap#Pass2026!',
      confirmPassword: 'SyntheticBootstrap#Pass2026!',
    }),
  });

  assert.equal(created.role, 'Admin');
  assert.equal(created.email, 'bootstrap.admin@example.com');
  assert.match(insertedParams[2], /^\$2[aby]\$12\$/);

  await assert.rejects(
    () =>
      bootstrapFirstAdmin({
        poolOverride: mockPool,
        readInputsFn: async () => ({
          fullName: 'Second Admin',
          email: 'second.admin@example.com',
          password: 'SyntheticBootstrap#Pass2026!',
          confirmPassword: 'SyntheticBootstrap#Pass2026!',
        }),
      }),
    (err) => err.code === 'ADMIN_ALREADY_EXISTS'
  );
});

test('session.repository SQL enforces non-revoked, unexpired sessions and server-side revocation', async () => {
  const queries = [];
  const mockPool = {
    async query(sql, params) {
      queries.push({ sql, params });
      if (sql.includes('SELECT id, user_id')) {
        return { rows: [] };
      }
      return { rows: [{ id: 's1', revoked_at: '2026-11-26T18:00:00Z' }] };
    },
  };

  await findActiveSessionById('s1', mockPool);
  await revokeSessionById('s1', mockPool);
  await revokeAllUserSessions('u1', mockPool);

  assert.ok(queries[0].sql.includes('revoked_at IS NULL'));
  assert.ok(queries[0].sql.includes('expires_at > NOW()'));
  assert.ok(queries[1].sql.includes('SET revoked_at = NOW()'));
  assert.ok(queries[2].sql.includes('WHERE user_id = $1'));
});
