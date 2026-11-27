import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import test from 'node:test';
import { createApp } from '../src/app.js';
import { createRateLimiter } from '../src/middleware/rateLimit.js';
import { appendAuditLog } from '../src/repositories/audit.repository.js';
import {
  detectSuspiciousActivity,
  safeRecordAuditEvent,
  sanitizeAuditMetadata,
} from '../src/services/audit.service.js';
import {
  computeAuditEntryHash,
  GENESIS_HASH,
  verifyAuditLogChain,
} from '../src/utils/auditHash.js';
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

test('auditHash computes deterministic SHA-256 across JSONB key reordering and detects tampering or deletion', () => {
  const t1 = '2026-11-27T06:00:00.000Z';
  const t2 = '2026-11-27T06:01:00.000Z';
  const t3 = '2026-11-27T06:02:00.000Z';

  const h1 = computeAuditEntryHash({
    previousHash: GENESIS_HASH,
    createdAt: t1,
    actorId: 'u1',
    actorRole: 'Employee',
    action: 'LOGIN_SUCCESS',
    resourceType: 'auth_session',
    resourceId: 's1',
    status: 'SUCCESS',
    metadata: { b: 2, a: 1 },
  });

  const h2 = computeAuditEntryHash({
    previousHash: h1,
    createdAt: t2,
    actorId: 'u1',
    actorRole: 'Employee',
    action: 'DOCUMENT_UPLOADED',
    resourceType: 'document',
    resourceId: 'd1',
    status: 'SUCCESS',
    metadata: { sizeBytes: 500 },
  });

  const h3 = computeAuditEntryHash({
    previousHash: h2,
    createdAt: t3,
    actorId: 'u1',
    actorRole: 'Employee',
    action: 'LOGOUT',
    resourceType: 'auth_session',
    resourceId: 's1',
    status: 'SUCCESS',
    metadata: {},
  });

  // Simulate PostgreSQL JSONB reordering keys ({ a: 1, b: 2 })
  const entries = [
    {
      id: 'e1',
      sequenceNo: 1,
      actorId: 'u1',
      actorRole: 'Employee',
      action: 'LOGIN_SUCCESS',
      resourceType: 'auth_session',
      resourceId: 's1',
      status: 'SUCCESS',
      metadata: { a: 1, b: 2 },
      previousHash: GENESIS_HASH,
      entryHash: h1,
      createdAt: t1,
    },
    {
      id: 'e2',
      sequenceNo: 2,
      actorId: 'u1',
      actorRole: 'Employee',
      action: 'DOCUMENT_UPLOADED',
      resourceType: 'document',
      resourceId: 'd1',
      status: 'SUCCESS',
      metadata: { sizeBytes: 500 },
      previousHash: h1,
      entryHash: h2,
      createdAt: t2,
    },
    {
      id: 'e3',
      sequenceNo: 3,
      actorId: 'u1',
      actorRole: 'Employee',
      action: 'LOGOUT',
      resourceType: 'auth_session',
      resourceId: 's1',
      status: 'SUCCESS',
      metadata: {},
      previousHash: h2,
      entryHash: h3,
      createdAt: t3,
    },
  ];

  const validRes = verifyAuditLogChain(entries);
  assert.equal(validRes.integrity, 'verified');
  assert.equal(validRes.valid, true);
  assert.equal(validRes.verifiedCount, 3);

  // Tamper entry #2 payload silently
  const tamperedEntries = entries.map((e) => ({ ...e, metadata: { ...e.metadata } }));
  tamperedEntries[1].metadata.sizeBytes = 9999;
  const tamperedRes = verifyAuditLogChain(tamperedEntries);
  assert.equal(tamperedRes.integrity, 'tampered');
  assert.equal(tamperedRes.brokenAt.sequenceNo, 2);
  assert.equal(tamperedRes.brokenAt.reason, 'ENTRY_HASH_MISMATCH');

  // Delete intermediate entry #2 -> breaks chain link at entry #3
  const deletedMid = [entries[0], entries[2]];
  const brokenRes = verifyAuditLogChain(deletedMid);
  assert.equal(brokenRes.integrity, 'tampered');
  assert.equal(brokenRes.brokenAt.sequenceNo, 3);
  assert.equal(brokenRes.brokenAt.reason, 'BROKEN_CHAIN_LINK');
});

test('appendAuditLog uses advisory lock inside transaction and sanitizeAuditMetadata strips credentials', async () => {
  const cleaned = sanitizeAuditMetadata({
    operation: 'login',
    password: 'SecretValue',
    jwt_secret: 'abc',
    token: 'xyz',
    nested: { authorization: 'Bearer 123', reason: 'ok' },
  });
  assert.deepEqual(cleaned, { operation: 'login', nested: { reason: 'ok' } });

  const queries = [];
  const mockPool = {
    async connect() {
      return {
        async query(sql, params) {
          queries.push({ sql, params });
          if (sql.includes('SELECT entry_hash FROM public.audit_logs')) {
            return { rows: [] };
          }
          if (sql.includes('INSERT INTO public.audit_logs')) {
            return {
              rows: [
                {
                  id: 'e1',
                  sequence_no: 1,
                  actor_id: params[0],
                  actor_role: params[1],
                  action: params[2],
                  resource_type: params[3],
                  resource_id: params[4],
                  status: params[5],
                  ip_address: params[6],
                  user_agent: params[7],
                  metadata: JSON.parse(params[8]),
                  previous_hash: params[9],
                  entry_hash: params[10],
                  created_at: params[11],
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

  const entry = await appendAuditLog(
    {
      actorId: 'u1',
      actorRole: 'Admin',
      action: 'USER_ROLE_UPDATED',
      resourceType: 'user',
      resourceId: 'u2',
      status: 'SUCCESS',
      metadata: { newRole: 'Manager' },
    },
    mockPool
  );

  assert.equal(queries[0].sql, 'BEGIN');
  assert.ok(queries[1].sql.includes('pg_advisory_xact_lock'));
  assert.equal(entry.previousHash, GENESIS_HASH);
  assert.match(entry.entryHash, /^[0-9a-f]{64}$/);
  assert.equal(queries[queries.length - 1].sql, 'COMMIT');
});

test('Phase 6: Security monitoring detects brute force, lockouts, RBAC probing, and enforces Auditor/Admin access', async () => {
  const password = 'SyntheticAudit#Password2026!';
  const passwordHash = await hashPassword(password);

  const auditorId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
  const employeeId = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
  const usersById = new Map([
    [auditorId, { id: auditorId, email: 'auditor.m6@example.com', fullName: 'Auditor M6', role: 'Auditor', passwordHash, isActive: true, createdAt: '2026-11-27T00:00:00Z' }],
    [employeeId, { id: employeeId, email: 'employee.m6@example.com', fullName: 'Employee M6', role: 'Employee', passwordHash, isActive: true, createdAt: '2026-11-27T00:00:00Z' }],
  ]);

  const sessions = new Map();
  const auditChain = [];

  const appendInMemory = async (ev) => {
    const previousHash =
      auditChain.length > 0 ? auditChain[auditChain.length - 1].entryHash : GENESIS_HASH;
    const createdAt = new Date().toISOString();
    const entryHash = computeAuditEntryHash({
      previousHash,
      createdAt,
      actorId: ev.actorId || null,
      actorRole: ev.actorRole || null,
      action: ev.action,
      resourceType: ev.resourceType,
      resourceId: ev.resourceId || null,
      status: ev.status,
      metadata: ev.metadata || {},
    });
    const row = {
      id: crypto.randomUUID(),
      sequenceNo: auditChain.length + 1,
      actorId: ev.actorId || null,
      actorRole: ev.actorRole || null,
      action: ev.action,
      resourceType: ev.resourceType,
      resourceId: ev.resourceId || null,
      status: ev.status,
      ipAddress: ev.ipAddress || '127.0.0.1',
      userAgent: ev.userAgent || null,
      metadata: ev.metadata || {},
      previousHash,
      entryHash,
      createdAt,
    };
    auditChain.push(row);
    return row;
  };

  const app = createApp({
    loginRateLimiter: createRateLimiter({ maxRequests: 50, windowMs: 60_000 }),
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
        createdAt: u.createdAt,
      };
    },
    recordFailedLoginFn: async (userId) => {
      const u = usersById.get(userId);
      u.failedLoginAttempts = (u.failedLoginAttempts || 0) + 1;
      if (u.failedLoginAttempts >= 5) {
        u.lockedUntil = new Date(Date.now() + 15 * 60 * 1000).toISOString();
      }
      return { failedLoginAttempts: u.failedLoginAttempts, lockedUntil: u.lockedUntil };
    },
    resetLoginFailuresFn: async () => {},
    createSessionFn: async ({ userId, expiresAt }) => {
      const id = crypto.randomUUID();
      const s = { id, userId, expiresAt: expiresAt.toISOString(), revokedAt: null };
      sessions.set(id, s);
      return s;
    },
    findSessionFn: async (id) => {
      const s = sessions.get(id);
      if (!s || s.revokedAt || new Date(s.expiresAt) <= new Date()) return null;
      return s;
    },
    listLogsFn: async ({ status }) =>
      [...auditChain]
        .reverse()
        .filter((l) => (!status ? true : l.status === status)),
    listAllOrderedFn: async () => [...auditChain],
    recordAuditFn: (ev) => safeRecordAuditEvent(appendInMemory, ev),
  });

  await withServer(app, async (baseUrl) => {
    // Trigger 5 failed logins on Employee -> triggers LOGIN_FAILED burst + ACCOUNT_LOCKED
    for (let i = 0; i < 5; i++) {
      await fetch(`${baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'employee.m6@example.com', password: 'WrongPassword123!' }),
      });
    }

    // Login as Auditor
    const audLogin = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'auditor.m6@example.com', password }),
    });
    assert.equal(audLogin.status, 200);
    const cookies = parseSetCookies(audLogin);
    const audCookie = `${ACCESS_TOKEN_COOKIE}=${cookies.get(ACCESS_TOKEN_COOKIE)}; ${CSRF_TOKEN_COOKIE}=${cookies.get(CSRF_TOKEN_COOKIE)}`;

    // Auditor verifies chain integrity -> verified
    const verifyRes = await fetch(`${baseUrl}/api/audit/verify`, {
      headers: { Cookie: audCookie },
    });
    const verifyBody = await verifyRes.json();
    assert.equal(verifyRes.status, 200);
    assert.equal(verifyBody.integrity, 'verified');
    assert.equal(verifyBody.totalEntries, 6);

    // Auditor accesses monitoring dashboard -> detects brute-force & lockout alerts
    const monRes = await fetch(`${baseUrl}/api/audit/monitoring`, {
      headers: { Cookie: audCookie },
    });
    const monBody = await monRes.json();
    assert.equal(monRes.status, 200);
    assert.equal(monRes.headers.get('cache-control'), 'no-store');
    assert.equal(monBody.metrics.failedLoginCount24h, 4);
    assert.equal(monBody.metrics.lockoutCount, 1);
    assert.ok(monBody.alerts.some((a) => a.type === 'BRUTE_FORCE_SUSPECTED'));
    assert.ok(monBody.alerts.some((a) => a.type === 'ACCOUNT_LOCKOUT'));

    // Tamper audit chain directly -> monitoring detects AUDIT_CHAIN_TAMPERED (CRITICAL)
    auditChain[2].action = 'LOGIN_SUCCESS';
    const tamperedMon = await (
      await fetch(`${baseUrl}/api/audit/monitoring`, { headers: { Cookie: audCookie } })
    ).json();
    assert.equal(tamperedMon.chainVerification.integrity, 'tampered');
    assert.ok(tamperedMon.alerts.some((a) => a.type === 'AUDIT_CHAIN_TAMPERED'));

    // Unauthenticated access to audit routes -> 401
    assert.equal((await fetch(`${baseUrl}/api/audit/logs`)).status, 401);
  });

  // Direct unit check on detectSuspiciousActivity for probing & document integrity mismatch
  const probeAnalysis = detectSuspiciousActivity(
    [
      { id: '1', action: 'DOCUMENT_ACCESS_DENIED', status: 'DENIED', ipAddress: '10.0.0.5', createdAt: new Date().toISOString() },
      { id: '2', action: 'DOCUMENT_ACCESS_DENIED', status: 'DENIED', ipAddress: '10.0.0.5', createdAt: new Date().toISOString() },
      { id: '3', action: 'DOCUMENT_ACCESS_DENIED', status: 'DENIED', ipAddress: '10.0.0.5', createdAt: new Date().toISOString() },
      { id: '4', action: 'DOCUMENT_INTEGRITY_FAILED', status: 'FAILURE', resourceId: 'doc-9', createdAt: new Date().toISOString() },
    ],
    { valid: true }
  );
  assert.ok(probeAnalysis.alerts.some((a) => a.type === 'UNAUTHORIZED_PROBING'));
  assert.ok(probeAnalysis.alerts.some((a) => a.type === 'DOCUMENT_HASH_MISMATCH'));
});
