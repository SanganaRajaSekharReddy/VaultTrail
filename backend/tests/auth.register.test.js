import assert from 'node:assert/strict';
import test from 'node:test';
import { createApp } from '../src/app.js';
import { createRateLimiter } from '../src/middleware/rateLimit.js';
import { createEmployeeUser } from '../src/repositories/user.repository.js';
import {
  getBcryptCost,
  hashPassword,
  MAX_PASSWORD_BYTES,
  MIN_BCRYPT_COST,
  verifyPassword,
} from '../src/utils/password.js';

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

test('getBcryptCost enforces minimum cost factor of 12', () => {
  assert.equal(getBcryptCost(undefined), MIN_BCRYPT_COST);
  assert.equal(getBcryptCost('8'), MIN_BCRYPT_COST);
  assert.equal(getBcryptCost('12'), 12);
  assert.equal(getBcryptCost('13'), 13);
});

test('hashPassword and verifyPassword enforce >=12 cost, min 12 chars, and 72-byte UTF-8 boundary', async () => {
  const secret = 'SyntheticVault#Pass2026!';
  const hashed = await hashPassword(secret);

  assert.match(hashed, /^\$2[aby]\$12\$/);
  assert.equal(await verifyPassword(secret, hashed), true);
  assert.equal(await verifyPassword('WrongSynthetic#Pass2026!', hashed), false);

  await assert.rejects(() => hashPassword('short-11-ch'), (err) => err.code === 'PASSWORD_TOO_SHORT');
  await assert.rejects(() => hashPassword('            '), (err) => err.code === 'PASSWORD_BLANK');

  // 73 ASCII bytes exceeds bcrypt 72-byte limit
  await assert.rejects(
    () => hashPassword('A'.repeat(MAX_PASSWORD_BYTES + 1)),
    (err) => err.code === 'PASSWORD_TOO_LONG'
  );

  // 40 2-byte UTF-8 characters = 40 chars (<=72 chars) but 80 UTF-8 bytes (>72 bytes)
  const multiByte80 = 'é'.repeat(40);
  assert.equal(multiByte80.length, 40);
  assert.equal(Buffer.byteLength(multiByte80, 'utf8'), 80);
  await assert.rejects(() => hashPassword(multiByte80), (err) => err.code === 'PASSWORD_TOO_LONG');
  assert.equal(await verifyPassword(multiByte80, hashed), false);
});

test('POST /api/auth/register creates Employee user, normalizes email, and omits passwordHash', async () => {
  let capturedUserInput = null;
  const app = createApp({
    createUser: async ({ fullName, email, passwordHash }) => {
      capturedUserInput = { fullName, email, passwordHash };
      return {
        id: '11111111-1111-4111-8111-111111111111',
        email,
        fullName,
        role: 'Employee',
        isActive: true,
        createdAt: '2026-11-26T10:56:00.000Z',
      };
    },
  });

  await withServer(app, async (baseUrl) => {
    const res = await fetch(`${baseUrl}/api/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        fullName: '  Synthetic Tester  ',
        email: '  Synthetic.Employee+Test@Example.COM ',
        password: 'SyntheticVault#Pass2026!',
      }),
    });

    const rawText = await res.text();
    const body = JSON.parse(rawText);

    assert.equal(res.status, 201);
    assert.equal(body.status, 'ok');
    assert.equal(body.user.email, 'synthetic.employee+test@example.com');
    assert.equal(body.user.fullName, 'Synthetic Tester');
    assert.equal(body.user.role, 'Employee');
    assert.equal('passwordHash' in body.user, false);
    assert.equal('password_hash' in body.user, false);
    assert.equal(rawText.includes('SyntheticVault#Pass2026!'), false);
    assert.equal(rawText.includes('$2b$'), false);

    assert.ok(capturedUserInput);
    assert.equal(capturedUserInput.email, 'synthetic.employee+test@example.com');
    assert.match(capturedUserInput.passwordHash, /^\$2[aby]\$12\$/);
  });
});

test('POST /api/auth/register rejects invalid inputs (short password, >72-byte password, invalid email)', async () => {
  const app = createApp({
    createUser: async () => {
      throw new Error('Should not be called on invalid input');
    },
  });

  await withServer(app, async (baseUrl) => {
    const cases = [
      { fullName: '', email: 'user@example.com', password: 'SyntheticVault#Pass2026!' },
      { fullName: 'Synthetic User', email: 'not-an-email', password: 'SyntheticVault#Pass2026!' },
      { fullName: 'Synthetic User', email: 'user@example.com', password: 'too-short' },
      { fullName: 'Synthetic User', email: 'user@example.com', password: 'B'.repeat(73) },
    ];

    for (const payload of cases) {
      const res = await fetch(`${baseUrl}/api/auth/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const body = await res.json();
      assert.equal(res.status, 400);
      assert.equal(body.status, 'error');
    }
  });
});

test('POST /api/auth/register blocks privilege escalation attempts for Admin, Manager, and Auditor roles', async () => {
  let called = false;
  const app = createApp({
    createUser: async () => {
      called = true;
      return {};
    },
  });

  await withServer(app, async (baseUrl) => {
    for (const attemptedRole of ['Admin', 'Manager', 'Auditor']) {
      const res = await fetch(`${baseUrl}/api/auth/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          fullName: 'Escalation Tester',
          email: 'escalation.tester@example.com',
          password: 'SyntheticVault#Pass2026!',
          role: attemptedRole,
        }),
      });
      const body = await res.json();

      assert.equal(res.status, 400);
      assert.equal(body.status, 'error');
      assert.equal(called, false);
    }
  });
});

test('POST /api/auth/register handles duplicate registration safely without leaking account details', async () => {
  const app = createApp({
    createUser: async () => {
      const err = new Error('duplicate key value violates unique constraint "users_email_key"');
      err.code = '23505';
      throw err;
    },
  });

  await withServer(app, async (baseUrl) => {
    const res = await fetch(`${baseUrl}/api/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        fullName: 'Duplicate Tester',
        email: 'duplicate.tester@example.com',
        password: 'SyntheticVault#Pass2026!',
      }),
    });

    const rawText = await res.text();
    const body = JSON.parse(rawText);

    assert.equal(res.status, 409);
    assert.equal(body.status, 'error');
    assert.equal(body.message, 'Unable to complete registration with the provided details.');
    assert.equal(rawText.includes('users_email_key'), false);
    assert.equal(rawText.includes('duplicate.tester@example.com'), false);
  });
});

test('createEmployeeUser uses parameterized PostgreSQL query and hardcodes Employee role (SQLi prevention)', async () => {
  let capturedSql = '';
  let capturedParams = [];
  const sqliName = "Robert'); DROP TABLE users;--";

  const mockPool = {
    async query(sql, params) {
      capturedSql = sql;
      capturedParams = params;
      return {
        rows: [
          {
            id: '22222222-2222-4222-8222-222222222222',
            email: params[1],
            full_name: params[0],
            role: 'Employee',
            is_active: true,
            created_at: '2026-11-26T10:56:00.000Z',
          },
        ],
      };
    },
  };

  const user = await createEmployeeUser(
    {
      fullName: sqliName,
      email: 'sqli.test@example.com',
      passwordHash: '$2b$12$syntheticplaceholderhashvalue000000000000000000000000',
    },
    mockPool
  );

  assert.ok(capturedSql.includes("VALUES ($1, $2, $3, 'Employee')"));
  assert.equal(capturedSql.includes(sqliName), false);
  assert.deepEqual(capturedParams[0], sqliName);
  assert.equal(user.role, 'Employee');
});

test('POST /api/auth/register enforces rate limiting (429), body size limit (413), and generic 500 errors', async () => {
  const limiter = createRateLimiter({
    windowMs: 60_000,
    maxRequests: 2,
    message: 'Too many registration attempts. Please try again later.',
  });

  let shouldFailDb = false;
  const app = createApp({
    registerRateLimiter: limiter,
    hashPasswordFn: async () => '$2b$12$syntheticplaceholderhashvalue000000000000000000000000',
    createUser: async ({ fullName, email }) => {
      if (shouldFailDb) {
        const err = new Error('connection refused postgres://secret@internal:5432/db');
        err.code = 'ECONNREFUSED';
        throw err;
      }
      return {
        id: '33333333-3333-4333-8333-333333333333',
        email,
        fullName,
        role: 'Employee',
        isActive: true,
        createdAt: '2026-11-26T10:56:00.000Z',
      };
    },
  });

  await withServer(app, async (baseUrl) => {
    const validPayload = JSON.stringify({
      fullName: 'Rate Limit Tester',
      email: 'ratelimit.tester@example.com',
      password: 'SyntheticVault#Pass2026!',
    });

    // Oversized > 16kb body should return 413 (note: runs before rateLimiter)
    const oversized = await fetch(`${baseUrl}/api/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        fullName: 'A'.repeat(20_000),
        email: 'big@example.com',
        password: 'SyntheticVault#Pass2026!',
      }),
    });
    assert.equal(oversized.status, 413);

    // 1st allowed request -> 201
    const r1 = await fetch(`${baseUrl}/api/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: validPayload,
    });
    assert.equal(r1.status, 201);

    // 2nd allowed request triggers generic 500 error without leaking internal details
    shouldFailDb = true;
    const r2 = await fetch(`${baseUrl}/api/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: validPayload,
    });
    const r2Text = await r2.text();
    assert.equal(r2.status, 500);
    assert.equal(r2Text.includes('ECONNREFUSED'), false);
    assert.equal(r2Text.includes('postgres://'), false);

    // 3rd request exceeds maxRequests=2 -> 429 Too Many Requests
    const r3 = await fetch(`${baseUrl}/api/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: validPayload,
    });
    const r3Body = await r3.json();
    assert.equal(r3.status, 429);
    assert.equal(r3Body.status, 'error');
    assert.ok(r3.headers.get('retry-after'));
  });
});
