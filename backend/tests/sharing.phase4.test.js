import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import test from 'node:test';
import { createApp } from '../src/app.js';
import { createRateLimiter } from '../src/middleware/rateLimit.js';
import { hashShareToken } from '../src/repositories/sharing.repository.js';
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
    csrfToken,
    cookieHeader: `${ACCESS_TOKEN_COOKIE}=${accessToken}; ${CSRF_TOKEN_COOKIE}=${csrfToken}`,
  };
}

function createPhase4Store(users, initialDocs = []) {
  const usersById = new Map(users.map((u) => [u.id, { ...u }]));
  const sessions = new Map();
  const documents = new Map(initialDocs.map((d) => [d.id, { ...d }]));
  const permissions = new Map(); // `${docId}:${userId}` -> record
  const shareLinks = new Map(); // linkId -> record (with tokenHash)
  const storageObjects = new Map();
  const auditEvents = [];

  for (const d of initialDocs) {
    storageObjects.set(`${d.storageBucket}/${d.storageObjectPath}`, d.fileBuffer);
  }

  function resolveLinkStatus(link) {
    if (!link) return { status: 'NOT_FOUND', record: null };
    const doc = documents.get(link.documentId);
    if (!doc || doc.isArchived) return { status: 'NOT_FOUND', record: null };
    if (link.isRevoked) return { status: 'REVOKED', linkId: link.id, documentId: link.documentId, record: null };
    if (new Date(link.expiresAt) <= new Date()) {
      return { status: 'EXPIRED', linkId: link.id, documentId: link.documentId, record: null };
    }
    if (link.maxAccessCount !== null && link.accessCount >= link.maxAccessCount) {
      return { status: 'MAX_ACCESS_REACHED', linkId: link.id, documentId: link.documentId, record: null };
    }
    return {
      status: 'VALID',
      record: {
        linkId: link.id,
        documentId: doc.id,
        label: link.label,
        expiresAt: link.expiresAt,
        maxAccessCount: link.maxAccessCount,
        accessCount: link.accessCount,
        document: {
          id: doc.id,
          title: doc.title,
          originalFilename: doc.originalFilename,
          mimeType: doc.mimeType,
          sizeBytes: doc.sizeBytes,
          sha256Hash: doc.sha256Hash,
        },
        storageRef: { bucket: doc.storageBucket, objectPath: doc.storageObjectPath },
      },
    };
  }

  return {
    permissions,
    shareLinks,
    auditEvents,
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
          createdAt: u.createdAt,
        };
      },
      recordFailedLoginFn: async () => ({ failedLoginAttempts: 1, lockedUntil: null }),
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
      downloadObjectFn: async ({ bucket, objectPath }) =>
        Buffer.from(storageObjects.get(`${bucket}/${objectPath}`)),
      findDocumentAccessFn: async (docId, { userId, role }) => {
        const doc = documents.get(docId);
        if (!doc) return null;
        const perm = permissions.get(`${docId}:${userId}`);
        const activePerm =
          perm && !perm.revokedAt && (!perm.expiresAt || new Date(perm.expiresAt) > new Date())
            ? perm
            : null;
        const authorized = role === 'Admin' || doc.ownerId === userId || Boolean(activePerm);
        return {
          authorized,
          document: {
            id: doc.id,
            ownerId: doc.ownerId,
            title: doc.title,
            originalFilename: doc.originalFilename,
            mimeType: doc.mimeType,
            sizeBytes: doc.sizeBytes,
            sha256Hash: doc.sha256Hash,
            isArchived: false,
            ...(activePerm ? { permissionLevel: activePerm.permissionLevel } : {}),
            createdAt: doc.createdAt,
            updatedAt: doc.createdAt,
          },
          storageRef: { bucket: doc.storageBucket, objectPath: doc.storageObjectPath },
        };
      },
      upsertPermissionFn: async ({ documentId, userId, permissionLevel, grantedBy, expiresAt }) => {
        const target = usersById.get(userId);
        const rec = {
          id: crypto.randomUUID(),
          documentId,
          userId,
          userEmail: target?.email || null,
          userName: target?.fullName || null,
          userRole: target?.role || null,
          permissionLevel,
          grantedBy,
          expiresAt,
          revokedAt: null,
          createdAt: new Date().toISOString(),
          updatedAt: new Date().toISOString(),
        };
        permissions.set(`${documentId}:${userId}`, rec);
        return rec;
      },
      listPermissionsFn: async (documentId) =>
        [...permissions.values()].filter((p) => p.documentId === documentId),
      revokePermissionFn: async ({ documentId, targetUserId }) => {
        const key = `${documentId}:${targetUserId}`;
        const rec = permissions.get(key);
        if (!rec || rec.revokedAt) return null;
        rec.revokedAt = new Date().toISOString();
        return rec;
      },
      createShareLinkFn: async ({ documentId, createdBy, tokenHash, label, expiresAt, maxAccessCount }) => {
        const rec = {
          id: crypto.randomUUID(),
          documentId,
          createdBy,
          tokenHash,
          label,
          expiresAt,
          isRevoked: false,
          revokedAt: null,
          revokedBy: null,
          maxAccessCount,
          accessCount: 0,
          lastAccessedAt: null,
          createdAt: new Date().toISOString(),
        };
        shareLinks.set(rec.id, rec);
        const { tokenHash: _th, ...publicLink } = rec;
        return publicLink;
      },
      listShareLinksFn: async (documentId) =>
        [...shareLinks.values()]
          .filter((l) => l.documentId === documentId)
          .map(({ tokenHash: _th, ...pub }) => pub),
      revokeShareLinkFn: async ({ linkId, documentId, revokedBy }) => {
        const link = shareLinks.get(linkId);
        if (!link || link.documentId !== documentId || link.isRevoked) return null;
        link.isRevoked = true;
        link.revokedAt = new Date().toISOString();
        link.revokedBy = revokedBy;
        const { tokenHash: _th, ...pub } = link;
        return pub;
      },
      findShareByTokenHashFn: async (tokenHash) => {
        for (const link of shareLinks.values()) {
          if (link.tokenHash === tokenHash) return resolveLinkStatus(link);
        }
        return { status: 'NOT_FOUND', record: null };
      },
      consumeShareByTokenHashFn: async (tokenHash) => {
        for (const link of shareLinks.values()) {
          if (link.tokenHash === tokenHash) {
            const check = resolveLinkStatus(link);
            if (check.status !== 'VALID') return check;
            link.accessCount += 1;
            link.lastAccessedAt = new Date().toISOString();
            return {
              ...check,
              record: {
                ...check.record,
                accessCount: link.accessCount,
              },
            };
          }
        }
        return { status: 'NOT_FOUND', record: null };
      },
      recordAuditFn: async (ev) => {
        auditEvents.push(ev);
        return ev;
      },
    },
  };
}

test('Phase 4: Owner grants/revokes role-based document permissions, prevents Auditor access, and blocks unauthorized sharing', async () => {
  const password = 'SyntheticShare#Password2026!';
  const passwordHash = await hashPassword(password);

  const ownerId = '11111111-1111-4111-8111-111111111111';
  const colleagueId = '22222222-2222-4222-8222-222222222222';
  const auditorId = '33333333-3333-4333-8333-333333333333';
  const docId = 'dddddddd-dddd-4ddd-8ddd-dddddddddddd';
  const fileBuffer = Buffer.from('Confidential contract text\n', 'utf8');
  const sha256Hash = crypto.createHash('sha256').update(fileBuffer).digest('hex');

  const store = createPhase4Store(
    [
      { id: ownerId, email: 'owner.s4@example.com', fullName: 'Owner S4', role: 'Employee', passwordHash, isActive: true, createdAt: '2026-11-27T00:00:00Z' },
      { id: colleagueId, email: 'colleague.s4@example.com', fullName: 'Colleague S4', role: 'Manager', passwordHash, isActive: true, createdAt: '2026-11-27T00:00:00Z' },
      { id: auditorId, email: 'auditor.s4@example.com', fullName: 'Auditor S4', role: 'Auditor', passwordHash, isActive: true, createdAt: '2026-11-27T00:00:00Z' },
    ],
    [
      {
        id: docId,
        ownerId,
        title: 'Vendor Contract',
        originalFilename: 'contract.txt',
        mimeType: 'text/plain',
        sizeBytes: fileBuffer.length,
        sha256Hash,
        storageBucket: 'vault-private',
        storageObjectPath: 'vault/1/contract.txt',
        fileBuffer,
        isArchived: false,
        createdAt: '2026-11-27T00:00:00Z',
      },
    ]
  );

  const app = createApp({
    ...store.deps,
    loginRateLimiter: createRateLimiter({ maxRequests: 50, windowMs: 60_000 }),
  });

  await withServer(app, async (baseUrl) => {
    const ownerSession = await loginSession(baseUrl, 'owner.s4@example.com', password);
    const colleagueSession = await loginSession(baseUrl, 'colleague.s4@example.com', password);
    const auditorSession = await loginSession(baseUrl, 'auditor.s4@example.com', password);

    // Colleague cannot view document or manage sharing before grant (403)
    assert.equal(
      (await fetch(`${baseUrl}/api/documents/${docId}`, { headers: { Cookie: colleagueSession.cookieHeader } })).status,
      403
    );
    assert.equal(
      (await fetch(`${baseUrl}/api/documents/${docId}/permissions`, { headers: { Cookie: colleagueSession.cookieHeader } })).status,
      403
    );

    // Granting permission to an Auditor must fail (400 separation of duties)
    const auditorGrant = await fetch(`${baseUrl}/api/documents/${docId}/permissions`, {
      method: 'POST',
      headers: {
        Cookie: ownerSession.cookieHeader,
        'X-CSRF-Token': ownerSession.csrfToken,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ email: 'auditor.s4@example.com', permissionLevel: 'read' }),
    });
    assert.equal(auditorGrant.status, 400);
    assert.equal(
      (await fetch(`${baseUrl}/api/documents/${docId}/permissions`, { headers: { Cookie: auditorSession.cookieHeader } })).status,
      403
    );

    // Grant read permission to Colleague (Manager)
    const grantRes = await fetch(`${baseUrl}/api/documents/${docId}/permissions`, {
      method: 'POST',
      headers: {
        Cookie: ownerSession.cookieHeader,
        'X-CSRF-Token': ownerSession.csrfToken,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ email: 'colleague.s4@example.com', permissionLevel: 'read', expiresInMinutes: 60 }),
    });
    assert.equal(grantRes.status, 201);

    // Colleague can now view & download document (200), but still cannot manage sharing (read != manage -> 403)
    assert.equal(
      (await fetch(`${baseUrl}/api/documents/${docId}`, { headers: { Cookie: colleagueSession.cookieHeader } })).status,
      200
    );
    assert.equal(
      (await fetch(`${baseUrl}/api/documents/${docId}/permissions`, { headers: { Cookie: colleagueSession.cookieHeader } })).status,
      403
    );

    // Owner revokes permission -> Colleague immediately receives 403 again
    const revokeRes = await fetch(`${baseUrl}/api/documents/${docId}/permissions/${colleagueId}`, {
      method: 'DELETE',
      headers: {
        Cookie: ownerSession.cookieHeader,
        'X-CSRF-Token': ownerSession.csrfToken,
      },
    });
    assert.equal(revokeRes.status, 200);
    assert.equal(
      (await fetch(`${baseUrl}/api/documents/${docId}`, { headers: { Cookie: colleagueSession.cookieHeader } })).status,
      403
    );
  });
});

test('Phase 4: Expiring sharing links store hashed tokens only, enforce max downloads, expire, and revoke immediately', async () => {
  const password = 'SyntheticLinks#Password2026!';
  const passwordHash = await hashPassword(password);

  const ownerId = '11111111-1111-4111-8111-111111111111';
  const docId = 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee';
  const fileBuffer = Buffer.from('Shared secret policy\n', 'utf8');
  const sha256Hash = crypto.createHash('sha256').update(fileBuffer).digest('hex');

  const store = createPhase4Store(
    [
      { id: ownerId, email: 'share.owner@example.com', fullName: 'Share Owner', role: 'Employee', passwordHash, isActive: true, createdAt: '2026-11-27T00:00:00Z' },
    ],
    [
      {
        id: docId,
        ownerId,
        title: 'Shared Policy',
        originalFilename: 'policy.txt',
        mimeType: 'text/plain',
        sizeBytes: fileBuffer.length,
        sha256Hash,
        storageBucket: 'vault-private',
        storageObjectPath: 'vault/1/policy.txt',
        fileBuffer,
        isArchived: false,
        createdAt: '2026-11-27T00:00:00Z',
      },
    ]
  );

  const app = createApp({
    ...store.deps,
    shareRateLimiter: createRateLimiter({ maxRequests: 20, windowMs: 60_000 }),
  });

  await withServer(app, async (baseUrl) => {
    const ownerSession = await loginSession(baseUrl, 'share.owner@example.com', password);

    // Create share link with maxAccessCount = 1
    const createRes = await fetch(`${baseUrl}/api/documents/${docId}/shares`, {
      method: 'POST',
      headers: {
        Cookie: ownerSession.cookieHeader,
        'X-CSRF-Token': ownerSession.csrfToken,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ label: 'One-Time Review', expiresInMinutes: 30, maxAccessCount: 1 }),
    });
    const createBody = await createRes.json();
    assert.equal(createRes.status, 201);
    assert.match(createBody.shareToken, /^[0-9a-f]{64}$/);

    // Stored record must hold SHA-256 hash, NOT raw token
    const storedLink = store.shareLinks.get(createBody.link.id);
    assert.equal(storedLink.tokenHash, hashShareToken(createBody.shareToken));
    assert.notEqual(storedLink.tokenHash, createBody.shareToken);

    // Preview metadata works (200)
    const metaRes = await fetch(`${baseUrl}/api/shares/${createBody.shareToken}`);
    assert.equal(metaRes.status, 200);

    // First download succeeds (200) and consumes maxAccessCount = 1
    const dl1 = await fetch(`${baseUrl}/api/shares/${createBody.shareToken}/download`);
    assert.equal(dl1.status, 200);
    assert.equal(Buffer.from(await dl1.arrayBuffer()).toString('utf8'), 'Shared secret policy\n');

    // Second download exceeds maxAccessCount -> 410 Gone
    const dl2 = await fetch(`${baseUrl}/api/shares/${createBody.shareToken}/download`);
    assert.equal(dl2.status, 410);

    // Create a second link and revoke it immediately
    const createRes2 = await fetch(`${baseUrl}/api/documents/${docId}/shares`, {
      method: 'POST',
      headers: {
        Cookie: ownerSession.cookieHeader,
        'X-CSRF-Token': ownerSession.csrfToken,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ label: 'Revocable Link', expiresInMinutes: 60 }),
    });
    const body2 = await createRes2.json();
    assert.equal(createRes2.status, 201);

    const revokeRes = await fetch(
      `${baseUrl}/api/documents/${docId}/shares/${body2.link.id}/revoke`,
      {
        method: 'POST',
        headers: {
          Cookie: ownerSession.cookieHeader,
          'X-CSRF-Token': ownerSession.csrfToken,
        },
      }
    );
    assert.equal(revokeRes.status, 200);

    // Revoked link immediately returns 410 Gone
    const afterRevoke = await fetch(`${baseUrl}/api/shares/${body2.shareToken}/download`);
    assert.equal(afterRevoke.status, 410);

    // Expired link returns 410 Gone
    const link2 = store.shareLinks.get(body2.link.id);
    link2.isRevoked = false;
    link2.expiresAt = new Date(Date.now() - 60_000).toISOString();
    const expiredRes = await fetch(`${baseUrl}/api/shares/${body2.shareToken}`);
    assert.equal(expiredRes.status, 410);

    // Malformed & unknown tokens
    assert.equal((await fetch(`${baseUrl}/api/shares/not-a-hex-token`)).status, 400);
    assert.equal((await fetch(`${baseUrl}/api/shares/${'a'.repeat(64)}`)).status, 404);
  });
});
