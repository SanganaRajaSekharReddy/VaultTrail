import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import test from 'node:test';
import { createApp } from '../src/app.js';
import { buildPoolConfig, buildSslConfig, testDatabaseConnection } from '../src/config/db.js';
import {
  buildSafeDatabaseUri,
  extractConnectionTargets,
  testEndpointWithSeparateParams,
} from '../src/db/testDbConnection.js';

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

test('buildSslConfig enforces strict TLS certificate verification and trusts Supabase Root 2021 CA', () => {
  const ssl = buildSslConfig('');
  assert.equal(ssl.rejectUnauthorized, true);
  assert.equal(ssl.minVersion, 'TLSv1.2');
  assert.ok(Array.isArray(ssl.ca));

  const supabaseRoot = ssl.ca[ssl.ca.length - 1];
  const cert = new crypto.X509Certificate(supabaseRoot);
  assert.equal(
    cert.fingerprint256,
    '80:70:25:AD:50:D4:ED:21:9D:2C:9C:7D:29:9C:00:4F:82:4E:B0:0C:F7:F6:5A:FE:F6:07:D0:7B:72:E6:CA:FA'
  );
});

test('buildPoolConfig enforces TLS and rejects missing or malformed DATABASE_URL', () => {
  assert.throws(
    () => buildPoolConfig(''),
    (err) => err.code === 'DB_CONFIG_INVALID'
  );

  assert.throws(
    () => buildPoolConfig('not-a-valid-postgres-uri'),
    (err) => err.code === 'DB_CONFIG_INVALID'
  );

  const validConfig = buildPoolConfig('postgresql://user:pass@localhost:5432/vaulttrail');
  assert.equal(validConfig.ssl.rejectUnauthorized, true);
  assert.equal(validConfig.ssl.minVersion, 'TLSv1.2');
  assert.equal(typeof validConfig.max, 'number');
});

test('testDatabaseConnection runs SELECT 1 and releases client', async () => {
  let executedSql = null;
  let released = false;

  const mockPool = {
    async connect() {
      return {
        async query(sql) {
          executedSql = sql;
          return { rows: [{ ok: 1 }] };
        },
        release() {
          released = true;
        },
      };
    },
  };

  const result = await testDatabaseConnection(mockPool);
  assert.equal(executedSql, 'SELECT 1 AS ok');
  assert.equal(released, true);
  assert.equal(result.connected, true);
  assert.equal(typeof result.latencyMs, 'number');
});

test('testDatabaseConnection still releases client when SELECT 1 fails', async () => {
  let released = false;

  const mockPool = {
    async connect() {
      return {
        async query() {
          const err = new Error('Simulated query error');
          err.code = 'ECONNRESET';
          throw err;
        },
        release() {
          released = true;
        },
      };
    },
  };

  await assert.rejects(() => testDatabaseConnection(mockPool), (err) => err.code === 'ECONNRESET');
  assert.equal(released, true);
});

test('GET /api/health/db returns HTTP 200 when database is connected', async () => {
  const app = createApp({
    checkDbConnection: async () => ({ connected: true, latencyMs: 12 }),
  });

  await withServer(app, async (baseUrl) => {
    const res = await fetch(`${baseUrl}/api/health/db`);
    const body = await res.json();

    assert.equal(res.status, 200);
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(body.status, 'ok');
    assert.equal(body.database, 'connected');
    assert.equal(body.latencyMs, 12);
    assert.ok(Date.parse(body.timestamp));
  });
});

test('GET /api/health/db returns HTTP 503 and hides raw database errors when unavailable', async () => {
  const app = createApp({
    checkDbConnection: async () => {
      const err = new Error(
        'password authentication failed for postgresql://postgres:supersecret@db.example.supabase.co:5432/postgres'
      );
      err.code = '28P01';
      throw err;
    },
  });

  await withServer(app, async (baseUrl) => {
    const res = await fetch(`${baseUrl}/api/health/db`);
    const rawText = await res.text();
    const body = JSON.parse(rawText);

    assert.equal(res.status, 503);
    assert.equal(body.status, 'error');
    assert.equal(body.database, 'unavailable');
    assert.equal(body.message, 'Database connection unavailable');
    assert.ok(Date.parse(body.timestamp));

    // Verify zero sensitive leakage in HTTP response
    assert.equal(rawText.includes('supersecret'), false);
    assert.equal(rawText.includes('supabase.co'), false);
    assert.equal(rawText.includes('28P01'), false);
    assert.equal(rawText.includes('password authentication failed'), false);
  });
});

test('testDbConnection separates Direct and Pooler targets, URL-encodes safely, and enforces strict TLS', async () => {
  const targets = extractConnectionTargets(
    'postgresql://postgres.abcdefghijklmnopqrst:p%40ss@aws-1-ap-southeast-1.pooler.supabase.com:5432/postgres'
  );
  assert.equal(targets.direct.host, 'db.abcdefghijklmnopqrst.supabase.co');
  assert.equal(targets.direct.user, 'postgres');
  assert.equal(targets.pooler.host, 'aws-1-ap-southeast-1.pooler.supabase.com');
  assert.equal(targets.pooler.user, 'postgres.abcdefghijklmnopqrst');

  const encoded = buildSafeDatabaseUri({
    host: 'aws-1-ap-southeast-1.pooler.supabase.com',
    port: 5432,
    database: 'postgres',
    user: 'postgres.abcdefghijklmnopqrst',
    password: 'p@ss#123/word?',
  });
  assert.ok(encoded.includes('p%40ss%23123%2Fword%3F'));

  class MockClientPass {
    constructor(cfg) {
      assert.equal(cfg.ssl.rejectUnauthorized, true);
      assert.equal(cfg.password, 'p@ss#123/word?');
    }
    async connect() {}
    async query(sql) {
      assert.equal(sql, 'SELECT 1 AS ok');
      return { rows: [{ ok: 1 }] };
    }
    async end() {}
  }

  const res = await testEndpointWithSeparateParams(
    'SESSION_POOLER',
    { ...targets.pooler, password: 'p@ss#123/word?' },
    { ClientClass: MockClientPass }
  );
  assert.equal(res.status, 'PASS');
  assert.ok(Date.parse(res.utcTimestamp));
});

test('extractConnectionTargets recovers real Supabase targets when DATABASE_URL contains placeholders', () => {
  const recovered = extractConnectionTargets(
    'postgresql://postgres.projectref:password@hostname:5432/postgres',
    {
      supabaseUrl: 'https://nvrguwcknvrfbiizmyou.supabase.co',
      defaultPoolerRegion: 'ap-southeast-1',
    }
  );

  assert.equal(recovered.usedFallbackFromSupabaseUrl, true);
  assert.equal(recovered.projectRef, 'nvrguwcknvrfbiizmyou');
  assert.equal(recovered.direct.host, 'db.nvrguwcknvrfbiizmyou.supabase.co');
  assert.equal(recovered.direct.user, 'postgres');
  assert.equal(recovered.pooler.host, 'aws-1-ap-southeast-1.pooler.supabase.com');
  assert.equal(recovered.pooler.user, 'postgres.nvrguwcknvrfbiizmyou');
  assert.equal(recovered.pooler.port, 5432);
  assert.equal(recovered.pooler.database, 'postgres');
});
