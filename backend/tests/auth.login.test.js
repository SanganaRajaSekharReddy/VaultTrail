import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import test from 'node:test';
import jwt from 'jsonwebtoken';
import { createApp } from '../src/app.js';
import { getJwtSecret, signAccessToken, verifyAccessToken } from '../src/config/jwt.js';
import { createRateLimiter } from '../src/middleware/rateLimit.js';
import {
  ACCESS_TOKEN_COOKIE,
  buildAccessCookieOptions,
  CSRF_TOKEN_COOKIE,
} from '../src/utils/cookies.js';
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
    const [pair, ...attrs] = header.split(';').map((s) => s.trim());
    const eqIdx = pair.indexOf('=');
    const name = pair.slice(0, eqIdx);
    const value = pair.slice(eqIdx + 1);
    parsed.set(name, { value, attrs, raw: header });
  }
  return parsed;
}

function buildCookieHeader(cookieMap) {
  return [...cookieMap.entries()]
    .map(([name, info]) => `${name}=${info.value}`)
    .join('; ');
}

function createInMemoryAuthStore({
  id = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
  email = 'synthetic.login@example.com',
  fullName = 'Synthetic Login User',
  role = 'Employee',
  passwordHash,
} = {}) {
  const userRecord = {
    id,
    email,
    fullName,
    role,
    passwordHash,
    isActive: true,
    failedLoginAttempts: 0,
    lockedUntil: null,
    lastLoginAt: null,
    createdAt: '2026-11-26T12:00:00.000Z',
  };

  const sessions = new Map();

  return {
    userRecord,
    sessions,
    deps: {
      findUserByEmailFn: async (lookupEmail) =>
        lookupEmail === userRecord.email ? { ...userRecord } : null,
      findUserByIdFn: async (lookupId) =>
        lookupId === userRecord.id
          ? {
              id: userRecord.id,
              email: userRecord.email,
              fullName: userRecord.fullName,
              role: userRecord.role,
              isActive: userRecord.isActive,
              lastLoginAt: userRecord.lastLoginAt,
              createdAt: userRecord.createdAt,
            }
          : null,
      recordFailedLoginFn: async () => {
        if (userRecord.lockedUntil && new Date(userRecord.lockedUntil) <= new Date()) {
          userRecord.failedLoginAttempts = 1;
        } else {
          userRecord.failedLoginAttempts += 1;
        }
        if (userRecord.failedLoginAttempts >= 5) {
          userRecord.lockedUntil = new Date(Date.now() + 15 * 60 * 1000).toISOString();
        } else {
          userRecord.lockedUntil = null;
        }
        return {
          failedLoginAttempts: userRecord.failedLoginAttempts,
          lockedUntil: userRecord.lockedUntil,
        };
      },
      resetLoginFailuresFn: async () => {
        userRecord.failedLoginAttempts = 0;
        userRecord.lockedUntil = null;
        userRecord.lastLoginAt = new Date().toISOString();
      },
      createSessionFn: async ({ userId, expiresAt }) => {
        const sessionId = crypto.randomUUID();
        const session = {
          id: sessionId,
          userId,
          expiresAt: expiresAt.toISOString(),
          revokedAt: null,
        };
        sessions.set(sessionId, session);
        return session;
      },
      findSessionFn: async (sessionId) => {
        const session = sessions.get(sessionId);
        if (!session || session.revokedAt) return null;
        if (new Date(session.expiresAt) <= new Date()) return null;
        return session;
      },
      revokeSessionFn: async (sessionId) => {
        const session = sessions.get(sessionId);
        if (!session || session.revokedAt) return false;
        session.revokedAt = new Date().toISOString();
        return true;
      },
    },
  };
}

test('JWT signing enforces explicit HS256 algorithm and rejects tampered, alg=none, and expired tokens', () => {
  const secret = crypto.randomBytes(32).toString('hex');
  const token = signAccessToken(
    {
      userId: '11111111-1111-4111-8111-111111111111',
      role: 'Employee',
      sessionId: '22222222-2222-4222-8222-222222222222',
    },
    secret
  );

  const decoded = verifyAccessToken(token, secret);
  assert.equal(decoded.sub, '11111111-1111-4111-8111-111111111111');
  assert.equal(decoded.role, 'Employee');

  // Tampered payload
  const parts = token.split('.');
  const fakePayload = Buffer.from(
    JSON.stringify({ ...decoded, role: 'Admin' }),
    'utf8'
  ).toString('base64url');
  assert.throws(() => verifyAccessToken(`${parts[0]}.${fakePayload}.${parts[2]}`, secret));

  // alg=none unsigned token attack
  const algNoneHeader = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString(
    'base64url'
  );
  assert.throws(() => verifyAccessToken(`${algNoneHeader}.${parts[1]}.`, secret));

  // Expired token
  const expiredToken = jwt.sign(
    { sub: '11111111-1111-4111-8111-111111111111', role: 'Employee', sid: 's1' },
    secret,
    {
      algorithm: 'HS256',
      expiresIn: -10,
      issuer: 'vaulttrail-api',
      audience: 'vaulttrail-client',
    }
  );
  assert.throws(() => verifyAccessToken(expiredToken, secret), /jwt expired/);
});

test('getJwtSecret rejects missing/short secrets in production and buildAccessCookieOptions enforces Secure in prod', () => {
  const origNodeEnv = process.env.NODE_ENV;
  const origSecret = process.env.JWT_SECRET;

  try {
    process.env.NODE_ENV = 'production';
    delete process.env.JWT_SECRET;
    assert.throws(() => getJwtSecret(), (err) => err.code === 'JWT_CONFIG_INVALID');

    process.env.JWT_SECRET = 'too-short-secret';
    assert.throws(() => getJwtSecret(), (err) => err.code === 'JWT_CONFIG_INVALID');

    const prodCookieOpts = buildAccessCookieOptions(900_000);
    assert.equal(prodCookieOpts.httpOnly, true);
    assert.equal(prodCookieOpts.sameSite, 'strict');
    assert.equal(prodCookieOpts.secure, true);
  } finally {
    process.env.NODE_ENV = origNodeEnv;
    if (origSecret === undefined) delete process.env.JWT_SECRET;
    else process.env.JWT_SECRET = origSecret;
  }
});

test('POST /api/auth/login succeeds with HttpOnly/SameSite cookies, /api/auth/me returns user, and /api/auth/logout revokes session', async () => {
  const password = 'SyntheticVault#Login2026!';
  const passwordHash = await hashPassword(password);
  const store = createInMemoryAuthStore({ passwordHash });
  const app = createApp(store.deps);

  await withServer(app, async (baseUrl) => {
    const loginRes = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: '  Synthetic.Login@Example.COM ',
        password,
      }),
    });

    const loginText = await loginRes.text();
    const loginBody = JSON.parse(loginText);

    assert.equal(loginRes.status, 200);
    assert.equal(loginBody.status, 'ok');
    assert.equal(loginBody.user.email, 'synthetic.login@example.com');
    assert.equal(loginBody.user.role, 'Employee');
    assert.equal('passwordHash' in loginBody.user, false);
    assert.equal(loginText.includes('$2b$'), false);
    assert.ok(loginBody.csrfToken);

    const cookies = parseSetCookies(loginRes);
    const accessCookie = cookies.get(ACCESS_TOKEN_COOKIE);
    const csrfCookie = cookies.get(CSRF_TOKEN_COOKIE);

    assert.ok(accessCookie);
    assert.ok(accessCookie.raw.includes('HttpOnly'));
    assert.ok(accessCookie.raw.includes('SameSite=Strict'));
    assert.ok(csrfCookie);
    assert.ok(csrfCookie.raw.includes('SameSite=Strict'));
    assert.equal(csrfCookie.raw.includes('HttpOnly'), false);

    const cookieHeader = buildCookieHeader(cookies);

    // Access protected /api/auth/me with cookie
    const meRes = await fetch(`${baseUrl}/api/auth/me`, {
      headers: { Cookie: cookieHeader },
    });
    const meBody = await meRes.json();
    assert.equal(meRes.status, 200);
    assert.equal(meBody.user.email, 'synthetic.login@example.com');
    assert.equal(meBody.user.role, 'Employee');

    // CSRF missing on logout must fail with 403 and keep session alive
    const badLogoutRes = await fetch(`${baseUrl}/api/auth/logout`, {
      method: 'POST',
      headers: { Cookie: cookieHeader },
    });
    assert.equal(badLogoutRes.status, 403);

    // Valid logout with matching X-CSRF-Token must succeed and revoke server session
    const logoutRes = await fetch(`${baseUrl}/api/auth/logout`, {
      method: 'POST',
      headers: {
        Cookie: cookieHeader,
        'X-CSRF-Token': csrfCookie.value,
      },
    });
    assert.equal(logoutRes.status, 200);

    // Reusing the previously captured cookie after server-side logout must return 401
    const replayMeRes = await fetch(`${baseUrl}/api/auth/me`, {
      headers: { Cookie: cookieHeader },
    });
    assert.equal(replayMeRes.status, 401);
  });
});

test('POST /api/auth/login returns generic 401 on wrong password or unknown account and locks after 5 failures', async () => {
  const realPassword = 'SyntheticVault#Lockout2026!';
  const passwordHash = await hashPassword(realPassword);
  const store = createInMemoryAuthStore({ passwordHash });
  const app = createApp({
    ...store.deps,
    loginRateLimiter: createRateLimiter({ maxRequests: 50, windowMs: 60_000 }),
  });

  await withServer(app, async (baseUrl) => {
    // Unknown email returns generic 401
    const unknownRes = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'nobody.synthetic@example.com',
        password: realPassword,
      }),
    });
    const unknownBody = await unknownRes.json();
    assert.equal(unknownRes.status, 401);
    assert.equal(unknownBody.message, 'Invalid email or password.');

    // Attempts 1..4 fail with generic 401
    for (let i = 1; i <= 4; i++) {
      const badRes = await fetch(`${baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: store.userRecord.email,
          password: 'WrongSynthetic#Password!',
        }),
      });
      const badBody = await badRes.json();
      assert.equal(badRes.status, 401);
      assert.equal(badBody.message, 'Invalid email or password.');
    }

    // 5th consecutive failed attempt locks the account (423 Locked)
    const fifthRes = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: store.userRecord.email,
        password: 'WrongSynthetic#Password!',
      }),
    });
    assert.equal(fifthRes.status, 423);
    assert.ok(store.userRecord.lockedUntil);

    // 6th attempt even with CORRECT password is blocked while locked
    const lockedCorrectRes = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: store.userRecord.email,
        password: realPassword,
      }),
    });
    assert.equal(lockedCorrectRes.status, 423);
    assert.equal(store.sessions.size, 0);
  });
});

test('POST /api/auth/login enforces rate limiting (429) and protected routes reject unauthorized/tampered requests (401)', async () => {
  const passwordHash = await hashPassword('SyntheticVault#Rate2026!');
  const store = createInMemoryAuthStore({ passwordHash });
  const app = createApp({
    ...store.deps,
    loginRateLimiter: createRateLimiter({
      windowMs: 60_000,
      maxRequests: 2,
      message: 'Too many login attempts. Please try again later.',
    }),
  });

  await withServer(app, async (baseUrl) => {
    // Unauthenticated /api/auth/me and tampered cookie -> 401
    const unauthMe = await fetch(`${baseUrl}/api/auth/me`);
    assert.equal(unauthMe.status, 401);

    const tamperedMe = await fetch(`${baseUrl}/api/auth/me`, {
      headers: { Cookie: `${ACCESS_TOKEN_COOKIE}=tampered.jwt.token` },
    });
    assert.equal(tamperedMe.status, 401);

    // Trigger rate limit on login after 2 requests
    for (let i = 0; i < 2; i++) {
      await fetch(`${baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: store.userRecord.email,
          password: 'WrongSynthetic#Password!',
        }),
      });
    }

    const rateLimitedRes = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: store.userRecord.email,
        password: 'WrongSynthetic#Password!',
      }),
    });
    assert.equal(rateLimitedRes.status, 429);
    assert.ok(rateLimitedRes.headers.get('retry-after'));
  });
});
