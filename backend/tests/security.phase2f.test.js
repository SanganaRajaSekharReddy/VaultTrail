import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import test from 'node:test';
import jwt from 'jsonwebtoken';
import { createApp } from '../src/app.js';
import { getJwtSecret, signAccessToken } from '../src/config/jwt.js';
import { createRateLimiter } from '../src/middleware/rateLimit.js';
import { findUserAuthByEmail, updateUserRole } from '../src/repositories/user.repository.js';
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

function createPhase2FStore(initialUsers) {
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
        const u = usersById.get(userId.toLowerCase());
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
        const u = usersById.get(userId.toLowerCase());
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
      recordFailedLoginFn: async (userId) => {
        const u = usersById.get(userId);
        u.failedLoginAttempts = (u.failedLoginAttempts || 0) + 1;
        if (u.failedLoginAttempts >= 5) {
          u.lockedUntil = new Date(Date.now() + 15 * 60 * 1000).toISOString();
        }
        return {
          failedLoginAttempts: u.failedLoginAttempts,
          lockedUntil: u.lockedUntil,
        };
      },
      resetLoginFailuresFn: async (userId) => {
        const u = usersById.get(userId);
        if (u) {
          u.failedLoginAttempts = 0;
          u.lockedUntil = null;
          u.lastLoginAt = new Date().toISOString();
        }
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
          if (s.userId === userId.toLowerCase() && !s.revokedAt) {
            s.revokedAt = new Date().toISOString();
            count += 1;
          }
        }
        return count;
      },
    },
  };
}

async function loginSession(baseUrl, email, password) {
  const res = await fetch(`${baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, password }),
  });
  assert.equal(res.status, 200);
  const cookies = parseSetCookies(res);
  const accessToken = cookies.get(ACCESS_TOKEN_COOKIE);
  const csrfToken = cookies.get(CSRF_TOKEN_COOKIE);
  return {
    accessToken,
    csrfToken,
    cookieHeader: `${ACCESS_TOKEN_COOKIE}=${accessToken}; ${CSRF_TOKEN_COOKIE}=${csrfToken}`,
  };
}

test('Phase 2F: Admin uppercase UUID self-modification attempt is blocked (403) and role changes revoke stale sessions', async () => {
  const password = 'SyntheticSec#Password2026!';
  const passwordHash = await hashPassword(password);
  const adminId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
  const managerId = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';

  const store = createPhase2FStore([
    { id: adminId, email: 'admin.2f@example.com', fullName: 'Admin 2F', role: 'Admin', passwordHash, isActive: true, createdAt: '2026-11-26T00:00:00Z' },
    { id: managerId, email: 'manager.2f@example.com', fullName: 'Manager 2F', role: 'Manager', passwordHash, isActive: true, createdAt: '2026-11-26T00:00:00Z' },
  ]);
  const app = createApp({
    ...store.deps,
    loginRateLimiter: createRateLimiter({ maxRequests: 50, windowMs: 60_000 }),
  });

  await withServer(app, async (baseUrl) => {
    const adminSession = await loginSession(baseUrl, 'admin.2f@example.com', password);
    const managerSession = await loginSession(baseUrl, 'manager.2f@example.com', password);

    // Regression: uppercase self UUID must still be blocked with 403 Forbidden
    const upperSelfRes = await fetch(`${baseUrl}/api/admin/users/${adminId.toUpperCase()}/role`, {
      method: 'PATCH',
      headers: {
        Cookie: adminSession.cookieHeader,
        'X-CSRF-Token': adminSession.csrfToken,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ role: 'Employee' }),
    });
    assert.equal(upperSelfRes.status, 403);

    const upperSelfStatusRes = await fetch(
      `${baseUrl}/api/admin/users/${adminId.toUpperCase()}/status`,
      {
        method: 'PATCH',
        headers: {
          Cookie: adminSession.cookieHeader,
          'X-CSRF-Token': adminSession.csrfToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ isActive: false }),
      }
    );
    assert.equal(upperSelfStatusRes.status, 403);

    // Demote Manager -> Employee and verify Manager's stale session is immediately invalidated
    const demoteRes = await fetch(`${baseUrl}/api/admin/users/${managerId}/role`, {
      method: 'PATCH',
      headers: {
        Cookie: adminSession.cookieHeader,
        'X-CSRF-Token': adminSession.csrfToken,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ role: 'Employee' }),
    });
    assert.equal(demoteRes.status, 200);

    const staleManagerMe = await fetch(`${baseUrl}/api/auth/me`, {
      headers: { Cookie: managerSession.cookieHeader },
    });
    assert.equal(staleManagerMe.status, 401);
  });
});

test('Phase 2F: Weak cookie-tossed CSRF tokens (<32 chars) and mismatched role claims in JWT are rejected', async () => {
  const password = 'SyntheticCsrf#Password2026!';
  const passwordHash = await hashPassword(password);
  const empId = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc';

  const store = createPhase2FStore([
    { id: empId, email: 'emp.2f@example.com', fullName: 'Employee 2F', role: 'Employee', passwordHash, isActive: true, createdAt: '2026-11-26T00:00:00Z' },
  ]);
  const app = createApp(store.deps);

  await withServer(app, async (baseUrl) => {
    const empSession = await loginSession(baseUrl, 'emp.2f@example.com', password);

    // Cookie-tossing attack with trivial 8-char matching CSRF token must fail (403)
    const weakCsrfRes = await fetch(`${baseUrl}/api/auth/logout`, {
      method: 'POST',
      headers: {
        Cookie: `${ACCESS_TOKEN_COOKIE}=${empSession.accessToken}; ${CSRF_TOKEN_COOKIE}=shorttok`,
        'X-CSRF-Token': 'shorttok',
      },
    });
    assert.equal(weakCsrfRes.status, 403);

    // Token signed with stale/mismatched role claim vs DB role must be rejected (401)
    const activeSessionId = [...store.sessions.keys()][0];
    const mismatchedRoleToken = signAccessToken(
      { userId: empId, role: 'Admin', sessionId: activeSessionId },
      getJwtSecret()
    );
    const mismatchRes = await fetch(`${baseUrl}/api/auth/me`, {
      headers: { Cookie: `${ACCESS_TOKEN_COOKIE}=${mismatchedRoleToken}` },
    });
    assert.equal(mismatchRes.status, 401);

    // Expired JWT signed with valid secret must be rejected (401)
    const expiredToken = jwt.sign(
      { sub: empId, role: 'Employee', sid: activeSessionId },
      getJwtSecret(),
      {
        algorithm: 'HS256',
        expiresIn: -5,
        issuer: 'vaulttrail-api',
        audience: 'vaulttrail-client',
      }
    );
    const expiredRes = await fetch(`${baseUrl}/api/auth/me`, {
      headers: { Cookie: `${ACCESS_TOKEN_COOKIE}=${expiredToken}` },
    });
    assert.equal(expiredRes.status, 401);
  });
});

test('Phase 2F: SQL injection inputs are safely rejected/parameterized and sensitive headers/errors prevent leakage', async () => {
  const queries = [];
  const mockPool = {
    async query(sql, params) {
      queries.push({ sql, params });
      return { rows: [] };
    },
  };

  await findUserAuthByEmail("' OR '1'='1", mockPool);
  await updateUserRole('11111111-1111-4111-8111-111111111111', 'Employee', mockPool);
  assert.ok(queries[0].sql.includes('WHERE email = $1'));
  assert.equal(queries[0].params[0], "' OR '1'='1");
  assert.ok(queries[1].sql.includes('SET role = $2'));

  const password = 'SyntheticLeak#Password2026!';
  const passwordHash = await hashPassword(password);
  const empId = 'dddddddd-dddd-4ddd-8ddd-dddddddddddd';
  const store = createPhase2FStore([
    { id: empId, email: 'leak.2f@example.com', fullName: 'Leak Check', role: 'Employee', passwordHash, isActive: true, createdAt: '2026-11-26T00:00:00Z' },
  ]);
  const app = createApp(store.deps);

  await withServer(app, async (baseUrl) => {
    // SQLi attempt in login email fails schema validation cleanly (400)
    const sqliLogin = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: "admin@example.com' OR 1=1--",
        password,
      }),
    });
    assert.equal(sqliLogin.status, 400);

    // 404 fallback must NOT reflect arbitrary URL input
    const xssPath = '/api/nonexistent/<script>alert(1)</script>';
    const notFoundRes = await fetch(`${baseUrl}${xssPath}`);
    const notFoundText = await notFoundRes.text();
    assert.equal(notFoundRes.status, 404);
    assert.equal(notFoundText.includes('<script>'), false);

    // Auth & RBAC endpoints must emit Cache-Control: no-store
    const empSession = await loginSession(baseUrl, 'leak.2f@example.com', password);
    const meRes = await fetch(`${baseUrl}/api/auth/me`, {
      headers: { Cookie: empSession.cookieHeader },
    });
    assert.equal(meRes.status, 200);
    assert.equal(meRes.headers.get('cache-control'), 'no-store');
    assert.equal(meRes.headers.get('pragma'), 'no-cache');

    // Employee-to-Admin access must return 403 "Forbidden: insufficient role permissions."
    const empToAdmin = await fetch(`${baseUrl}/api/admin/users`, {
      headers: { Cookie: empSession.cookieHeader },
    });
    const empToAdminBody = await empToAdmin.json();
    assert.equal(empToAdmin.status, 403);
    assert.equal(empToAdminBody.message, 'Forbidden: insufficient role permissions.');
  });
});
