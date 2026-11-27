import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import test from 'node:test';
import { createApp } from '../src/app.js';
import { getStorageConfig } from '../src/config/storage.js';
import { runConfigureStorageKey } from '../src/db/configureStorageKey.js';
import { createRateLimiter } from '../src/middleware/rateLimit.js';
import {
  createDocumentRecord,
  findDocumentAccessRecord,
  listAccessibleDocuments,
} from '../src/repositories/document.repository.js';
import { ACCESS_TOKEN_COOKIE, CSRF_TOKEN_COOKIE } from '../src/utils/cookies.js';
import {
  generateStorageObjectPath,
  MAX_DOCUMENT_SIZE_BYTES,
  validateDocumentUpload,
} from '../src/utils/fileValidator.js';
import { hashPassword } from '../src/utils/password.js';

function makeValidPdfBuffer() {
  return Buffer.from('%PDF-1.4\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>\n%%EOF\n', 'ascii');
}

function makeValidPngBuffer() {
  return Buffer.from([
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
    0x00, 0x00, 0x00, 0x0d,
    0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
    0x08, 0x06, 0x00, 0x00, 0x00,
  ]);
}

function makeValidJpegBuffer() {
  return Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0xff, 0xd9]);
}

/**
 * Builds a minimal valid ZIP container with local file headers for DOCX tests.
 */
function makeMinimalZipBuffer(entries) {
  const parts = [];
  for (const name of entries) {
    const nameBuf = Buffer.from(name, 'utf8');
    const header = Buffer.alloc(30);
    header.writeUInt32LE(0x04034b50, 0); // Local file header signature PK\x03\x04
    header.writeUInt16LE(20, 4);
    header.writeUInt16LE(nameBuf.length, 26);
    parts.push(header, nameBuf);
  }
  return Buffer.concat(parts);
}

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

function createVaultTestStore(users) {
  const usersById = new Map(users.map((u) => [u.id, { ...u }]));
  const sessions = new Map();
  const documents = new Map();
  const explicitPermissions = new Map(); // docId -> Set<userId>
  const storageObjects = new Map(); // `${bucket}/${objectPath}` -> Buffer

  return {
    documents,
    explicitPermissions,
    storageObjects,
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
      getBucketNameFn: () => 'vault-private',
      uploadObjectFn: async ({ bucket, objectPath, buffer }) => {
        storageObjects.set(`${bucket}/${objectPath}`, Buffer.from(buffer));
        return { bucket, objectPath };
      },
      downloadObjectFn: async ({ bucket, objectPath }) => {
        const buf = storageObjects.get(`${bucket}/${objectPath}`);
        if (!buf) {
          const err = new Error('Object not found');
          err.code = 'STORAGE_DOWNLOAD_FAILED';
          err.status = 502;
          throw err;
        }
        return Buffer.from(buf);
      },
      removeObjectFn: async ({ bucket, objectPath }) => {
        storageObjects.delete(`${bucket}/${objectPath}`);
      },
      createDocumentFn: async (record) => {
        const id = crypto.randomUUID();
        const owner = usersById.get(record.ownerId);
        const full = {
          id,
          ownerId: record.ownerId,
          ownerName: owner?.fullName || null,
          ownerEmail: owner?.email || null,
          title: record.title,
          originalFilename: record.originalFilename,
          mimeType: record.mimeType,
          sizeBytes: record.sizeBytes,
          sha256Hash: record.sha256Hash,
          storageBucket: record.storageBucket,
          storageObjectPath: record.storageObjectPath,
          isArchived: false,
          createdAt: new Date().toISOString(),
          updatedAt: new Date().toISOString(),
        };
        documents.set(id, full);
        const { storageBucket: _b, storageObjectPath: _p, ...publicDoc } = full;
        return publicDoc;
      },
      listDocumentsFn: async ({ userId, role }) => {
        const results = [];
        for (const doc of documents.values()) {
          const permitted = explicitPermissions.get(doc.id)?.has(userId) === true;
          if (role === 'Admin' || doc.ownerId === userId || permitted) {
            const { storageBucket: _b, storageObjectPath: _p, ...publicDoc } = doc;
            results.push(publicDoc);
          }
        }
        return results;
      },
      findDocumentAccessFn: async (docId, { userId, role }) => {
        const doc = documents.get(docId);
        if (!doc) return null;
        const permitted = explicitPermissions.get(doc.id)?.has(userId) === true;
        const authorized = role === 'Admin' || doc.ownerId === userId || permitted;
        const { storageBucket, storageObjectPath, ...publicDoc } = doc;
        return {
          authorized,
          document: publicDoc,
          storageRef: { bucket: storageBucket, objectPath: storageObjectPath },
        };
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
    csrfToken,
    cookieHeader: `${ACCESS_TOKEN_COOKIE}=${accessToken}; ${CSRF_TOKEN_COOKIE}=${csrfToken}`,
  };
}

test('fileValidator allows valid PDF, DOCX, TXT, PNG, and JPEG signatures and computes SHA-256', () => {
  const samples = [
    { originalname: 'policy.pdf', mimetype: 'application/pdf', buffer: makeValidPdfBuffer(), expectedMime: 'application/pdf' },
    {
      originalname: 'contract.docx',
      mimetype: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
      buffer: makeMinimalZipBuffer(['[Content_Types].xml', 'word/document.xml']),
      expectedMime: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    },
    { originalname: 'notes.txt', mimetype: 'text/plain', buffer: Buffer.from('VaultTrail audit note\n', 'utf8'), expectedMime: 'text/plain' },
    { originalname: 'diagram.png', mimetype: 'image/png', buffer: makeValidPngBuffer(), expectedMime: 'image/png' },
    { originalname: 'scan.jpeg', mimetype: 'image/jpeg', buffer: makeValidJpegBuffer(), expectedMime: 'image/jpeg' },
  ];

  for (const s of samples) {
    const out = validateDocumentUpload(s);
    assert.equal(out.mimeType, s.expectedMime);
    assert.match(out.sha256Hash, /^[0-9a-f]{64}$/);
    assert.equal(out.sizeBytes, s.buffer.length);
  }

  const objPath = generateStorageObjectPath('pdf');
  assert.match(objPath, /^vault\/[0-9a-f-]{36}\/[0-9a-f]{32}\.pdf$/);
});

test('fileValidator blocks executables, spoofed extensions/MIMEs, HTML scripts, generic ZIPs, path traversal, and >10 MB files', () => {
  // Disguised Windows PE executable (.exe -> .pdf)
  assert.throws(
    () =>
      validateDocumentUpload({
        originalname: 'evil.pdf',
        mimetype: 'application/pdf',
        buffer: Buffer.from('MZ\x90\x00\x03\x00\x00\x00', 'latin1'),
      }),
    (err) => err.code === 'EXECUTABLE_BLOCKED'
  );

  // Disguised shell script (#!) as .txt
  assert.throws(
    () =>
      validateDocumentUpload({
        originalname: 'script.txt',
        mimetype: 'text/plain',
        buffer: Buffer.from('#!/bin/sh\nrm -rf /\n', 'utf8'),
      }),
    (err) => err.code === 'EXECUTABLE_BLOCKED'
  );

  // Disguised HTML/XSS as .txt
  assert.throws(
    () =>
      validateDocumentUpload({
        originalname: 'xss.txt',
        mimetype: 'text/plain',
        buffer: Buffer.from('<script>alert(1)</script>', 'utf8'),
      }),
    (err) => err.code === 'INVALID_FILE_SIGNATURE'
  );

  // Plain ZIP without [Content_Types].xml + word/ disguised as .docx
  assert.throws(
    () =>
      validateDocumentUpload({
        originalname: 'archive.docx',
        mimetype: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
        buffer: makeMinimalZipBuffer(['payload.exe']),
      }),
    (err) => err.code === 'INVALID_FILE_SIGNATURE'
  );

  // PNG bytes disguised as .jpg
  assert.throws(
    () =>
      validateDocumentUpload({
        originalname: 'fake.jpg',
        mimetype: 'image/jpeg',
        buffer: makeValidPngBuffer(),
      }),
    (err) => err.code === 'INVALID_FILE_SIGNATURE'
  );

  // Unsupported extension (.exe / .html / .svg)
  assert.throws(
    () =>
      validateDocumentUpload({
        originalname: 'page.svg',
        mimetype: 'image/svg+xml',
        buffer: Buffer.from('<svg></svg>', 'utf8'),
      }),
    (err) => err.code === 'UNSUPPORTED_FILE_TYPE'
  );

  // Path traversal in filename
  assert.throws(
    () =>
      validateDocumentUpload({
        originalname: '../../etc/passwd.txt',
        mimetype: 'text/plain',
        buffer: Buffer.from('hello', 'utf8'),
      }),
    (err) => err.code === 'INVALID_FILENAME'
  );

  // Oversized > 10 MB
  assert.throws(
    () =>
      validateDocumentUpload({
        originalname: 'big.txt',
        mimetype: 'text/plain',
        buffer: Buffer.alloc(MAX_DOCUMENT_SIZE_BYTES + 1, 0x41),
      }),
    (err) => err.status === 413
  );
});

test('POST /api/documents, GET /api/documents, IDOR prevention, SHA-256 verification, and authenticated download work end-to-end', async () => {
  const password = 'SyntheticVault#Doc2026!';
  const passwordHash = await hashPassword(password);

  const empAId = '11111111-1111-4111-8111-111111111111';
  const empBId = '22222222-2222-4222-8222-222222222222';
  const auditorId = '33333333-3333-4333-8333-333333333333';
  const adminId = '44444444-4444-4444-8444-444444444444';

  const store = createVaultTestStore([
    { id: empAId, email: 'empa@example.com', fullName: 'Employee A', role: 'Employee', passwordHash, isActive: true, createdAt: '2026-11-27T00:00:00Z' },
    { id: empBId, email: 'empb@example.com', fullName: 'Employee B', role: 'Employee', passwordHash, isActive: true, createdAt: '2026-11-27T00:00:00Z' },
    { id: auditorId, email: 'auditor@example.com', fullName: 'Auditor User', role: 'Auditor', passwordHash, isActive: true, createdAt: '2026-11-27T00:00:00Z' },
    { id: adminId, email: 'admin@example.com', fullName: 'Admin User', role: 'Admin', passwordHash, isActive: true, createdAt: '2026-11-27T00:00:00Z' },
  ]);

  const app = createApp({
    ...store.deps,
    loginRateLimiter: createRateLimiter({ maxRequests: 50, windowMs: 60_000 }),
  });

  await withServer(app, async (baseUrl) => {
    // Unauthenticated access returns 401
    assert.equal((await fetch(`${baseUrl}/api/documents`)).status, 401);

    const empASession = await loginSession(baseUrl, 'empa@example.com', password);
    const empBSession = await loginSession(baseUrl, 'empb@example.com', password);
    const auditorSession = await loginSession(baseUrl, 'auditor@example.com', password);
    const adminSession = await loginSession(baseUrl, 'admin@example.com', password);

    const pdfBytes = makeValidPdfBuffer();
    const form = new FormData();
    form.append('title', 'Confidential Security Report');
    form.append('file', new Blob([pdfBytes], { type: 'application/pdf' }), 'report.pdf');

    // Missing CSRF token on upload must fail (403)
    const noCsrfUpload = await fetch(`${baseUrl}/api/documents`, {
      method: 'POST',
      headers: { Cookie: empASession.cookieHeader },
      body: form,
    });
    assert.equal(noCsrfUpload.status, 403);

    // Auditor cannot upload or list documents (403)
    const auditorForm = new FormData();
    auditorForm.append('file', new Blob([pdfBytes], { type: 'application/pdf' }), 'audit.pdf');
    const auditorUpload = await fetch(`${baseUrl}/api/documents`, {
      method: 'POST',
      headers: { Cookie: auditorSession.cookieHeader, 'X-CSRF-Token': auditorSession.csrfToken },
      body: auditorForm,
    });
    assert.equal(auditorUpload.status, 403);
    assert.equal(
      (await fetch(`${baseUrl}/api/documents`, { headers: { Cookie: auditorSession.cookieHeader } })).status,
      403
    );

    // Valid upload by Employee A
    const uploadRes = await fetch(`${baseUrl}/api/documents`, {
      method: 'POST',
      headers: { Cookie: empASession.cookieHeader, 'X-CSRF-Token': empASession.csrfToken },
      body: form,
    });
    const uploadText = await uploadRes.text();
    const uploadBody = JSON.parse(uploadText);
    assert.equal(uploadRes.status, 201);
    assert.equal(uploadBody.document.title, 'Confidential Security Report');
    assert.equal(uploadBody.document.mimeType, 'application/pdf');
    assert.equal(uploadText.includes('storageObjectPath'), false);
    assert.equal(uploadText.includes('vault-private'), false);
    assert.equal(store.storageObjects.size, 1);

    const docId = uploadBody.document.id;

    // Employee B cannot list, view metadata, verify, or download Employee A's document (IDOR blocked!)
    const empBList = await (await fetch(`${baseUrl}/api/documents`, { headers: { Cookie: empBSession.cookieHeader } })).json();
    assert.equal(empBList.documents.length, 0);
    assert.equal((await fetch(`${baseUrl}/api/documents/${docId}`, { headers: { Cookie: empBSession.cookieHeader } })).status, 403);
    assert.equal((await fetch(`${baseUrl}/api/documents/${docId}/verify`, { headers: { Cookie: empBSession.cookieHeader } })).status, 403);
    assert.equal((await fetch(`${baseUrl}/api/documents/${docId}/download`, { headers: { Cookie: empBSession.cookieHeader } })).status, 403);

    // Owner Employee A and Admin can verify and download securely
    const verifyRes = await fetch(`${baseUrl}/api/documents/${docId}/verify`, {
      headers: { Cookie: empASession.cookieHeader },
    });
    const verifyBody = await verifyRes.json();
    assert.equal(verifyRes.status, 200);
    assert.equal(verifyBody.integrity, 'verified');

    const downloadRes = await fetch(`${baseUrl}/api/documents/${docId}/download`, {
      headers: { Cookie: adminSession.cookieHeader },
    });
    const downloadedBuf = Buffer.from(await downloadRes.arrayBuffer());
    assert.equal(downloadRes.status, 200);
    assert.equal(downloadRes.headers.get('x-content-type-options'), 'nosniff');
    assert.ok(downloadRes.headers.get('content-disposition').startsWith('attachment;'));
    assert.equal(downloadRes.headers.get('cache-control'), 'no-store');
    assert.equal(Buffer.compare(downloadedBuf, pdfBytes), 0);

    // Tamper storage bytes -> verify detects tampering & download refuses with 500
    const [key] = [...store.storageObjects.keys()];
    store.storageObjects.set(key, Buffer.from('%PDF-1.4\nTAMPERED\n%%EOF\n', 'ascii'));

    const tamperedVerify = await (
      await fetch(`${baseUrl}/api/documents/${docId}/verify`, {
        headers: { Cookie: empASession.cookieHeader },
      })
    ).json();
    assert.equal(tamperedVerify.integrity, 'tampered');

    const tamperedDownload = await fetch(`${baseUrl}/api/documents/${docId}/download`, {
      headers: { Cookie: empASession.cookieHeader },
    });
    assert.equal(tamperedDownload.status, 500);
  });
});

test('Failed DB metadata insert cleans up private storage object (no orphaned files) and oversized multipart returns 413', async () => {
  const password = 'SyntheticOrphan#Doc2026!';
  const passwordHash = await hashPassword(password);
  const empId = '55555555-5555-4555-8555-555555555555';
  const store = createVaultTestStore([
    { id: empId, email: 'orphan@example.com', fullName: 'Orphan Check', role: 'Employee', passwordHash, isActive: true, createdAt: '2026-11-27T00:00:00Z' },
  ]);

  const app = createApp({
    ...store.deps,
    createDocumentFn: async () => {
      const err = new Error('Simulated DB insert failure');
      err.code = '23502';
      throw err;
    },
  });

  await withServer(app, async (baseUrl) => {
    const session = await loginSession(baseUrl, 'orphan@example.com', password);

    const form = new FormData();
    form.append('file', new Blob([makeValidPngBuffer()], { type: 'image/png' }), 'test.png');

    const failRes = await fetch(`${baseUrl}/api/documents`, {
      method: 'POST',
      headers: { Cookie: session.cookieHeader, 'X-CSRF-Token': session.csrfToken },
      body: form,
    });
    assert.equal(failRes.status, 500);
    assert.equal(store.storageObjects.size, 0, 'Orphaned storage object must be removed');

    // > 10 MB multipart upload rejected cleanly by Multer with 413
    const bigForm = new FormData();
    bigForm.append(
      'file',
      new Blob([Buffer.alloc(MAX_DOCUMENT_SIZE_BYTES + 1024, 0x41)], { type: 'text/plain' }),
      'huge.txt'
    );
    const bigRes = await fetch(`${baseUrl}/api/documents`, {
      method: 'POST',
      headers: { Cookie: session.cookieHeader, 'X-CSRF-Token': session.csrfToken },
      body: bigForm,
    });
    assert.equal(bigRes.status, 413);
  });
});

test('document.repository uses parameterized SQL and storage config fails closed when env vars are missing', async () => {
  const queries = [];
  const mockPool = {
    async query(sql, params) {
      queries.push({ sql, params });
      return {
        rows: [
          {
            id: 'd1',
            owner_id: 'u1',
            owner_name: 'Owner',
            owner_email: 'owner@example.com',
            title: 'Doc',
            original_filename: 'doc.pdf',
            mime_type: 'application/pdf',
            size_bytes: '120',
            sha256_hash: 'a'.repeat(64),
            storage_bucket: 'vault-private',
            storage_object_path: 'vault/1/2.pdf',
            is_archived: false,
            created_at: '2026-11-27T00:00:00Z',
            updated_at: '2026-11-27T00:00:00Z',
            has_explicit_permission: false,
          },
        ],
      };
    },
  };

  await createDocumentRecord(
    {
      ownerId: 'u1',
      title: 'Doc',
      originalFilename: 'doc.pdf',
      mimeType: 'application/pdf',
      sizeBytes: 120,
      sha256Hash: 'a'.repeat(64),
      storageBucket: 'vault-private',
      storageObjectPath: 'vault/1/2.pdf',
    },
    mockPool
  );
  await listAccessibleDocuments({ userId: 'u1', role: 'Employee' }, mockPool);
  const access = await findDocumentAccessRecord('d1', { userId: 'u2', role: 'Employee' }, mockPool);

  assert.ok(queries[0].sql.includes('VALUES ($1, $2, $3, $4, $5, $6, $7, $8)'));
  assert.ok(queries[1].sql.includes('d.owner_id = $1 OR dp.id IS NOT NULL'));
  assert.equal(access.authorized, false);

  const origUrl = process.env.SUPABASE_URL;
  const origKey = process.env.SUPABASE_SERVICE_ROLE_KEY;
  const origBucket = process.env.SUPABASE_STORAGE_BUCKET;
  try {
    delete process.env.SUPABASE_URL;
    delete process.env.SUPABASE_SERVICE_ROLE_KEY;
    assert.throws(() => getStorageConfig(), (err) => err.code === 'STORAGE_CONFIG_INVALID');

    // Reject truncated/non-JWT service_role key (prevents 403 Invalid Compact JWS)
    process.env.SUPABASE_URL = 'https://abcdefghijklmnopqrst.supabase.co';
    process.env.SUPABASE_SERVICE_ROLE_KEY = 'short-invalid-key19';
    assert.throws(() => getStorageConfig(), (err) => err.code === 'STORAGE_CONFIG_INVALID');

    // Reject placeholder URL/key values
    process.env.SUPABASE_URL = 'https://your-project-id.supabase.co';
    process.env.SUPABASE_SERVICE_ROLE_KEY = 'your-supabase-service-role-key-here';
    assert.throws(() => getStorageConfig(), (err) => err.code === 'STORAGE_CONFIG_INVALID');

    // Accept valid 3-segment Compact JWS or sb_secret_ key
    process.env.SUPABASE_URL = 'https://abcdefghijklmnopqrst.supabase.co';
    process.env.SUPABASE_SERVICE_ROLE_KEY = 'eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIn0.signaturepart12345';
    delete process.env.SUPABASE_STORAGE_BUCKET;
    const cfg = getStorageConfig();
    assert.equal(cfg.bucket, 'vault-private');

    process.env.SUPABASE_SERVICE_ROLE_KEY = 'sb_secret_synthetic_valid_key_1234567890';
    const cfg2 = getStorageConfig();
    assert.equal(cfg2.bucket, 'vault-private');
  } finally {
    if (origUrl !== undefined) process.env.SUPABASE_URL = origUrl;
    else delete process.env.SUPABASE_URL;
    if (origKey !== undefined) process.env.SUPABASE_SERVICE_ROLE_KEY = origKey;
    else delete process.env.SUPABASE_SERVICE_ROLE_KEY;
    if (origBucket !== undefined) process.env.SUPABASE_STORAGE_BUCKET = origBucket;
    else delete process.env.SUPABASE_STORAGE_BUCKET;
  }
});

test('runConfigureStorageKey rejects invalid/placeholder keys before contacting Supabase', async () => {
  await assert.rejects(
    () =>
      runConfigureStorageKey({
        readKeyFn: async () => 'your-supabase-service-role-key-here',
        supabaseUrl: 'https://abcdefghijklmnopqrst.supabase.co',
      }),
    (err) => /Invalid Supabase Storage key format/i.test(err.message)
  );
});
