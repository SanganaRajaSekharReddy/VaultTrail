import fs from 'node:fs';
import path from 'node:path';
import tls from 'node:tls';
import { fileURLToPath } from 'node:url';
import pg from 'pg';
import { isValidPostgresUri } from './env.js';

const { Pool } = pg;

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const supabaseCaPath = path.join(__dirname, 'certs', 'prod-ca-2021.crt');

let sharedPool = null;
let cachedSupabaseCa = null;

function getSupabaseRootCa() {
  if (cachedSupabaseCa !== null) {
    return cachedSupabaseCa;
  }

  cachedSupabaseCa = fs.existsSync(supabaseCaPath)
    ? fs.readFileSync(supabaseCaPath, 'utf8')
    : '';

  return cachedSupabaseCa;
}

/**
 * Builds strict TLS configuration for PostgreSQL connections.
 * Certificate verification is always enabled (rejectUnauthorized: true).
 * Includes the Supabase Root 2021 CA certificate alongside Node's trusted CAs
 * unless overridden via DATABASE_SSL_CA.
 */
export function buildSslConfig(customCa = process.env.DATABASE_SSL_CA) {
  const sslConfig = {
    rejectUnauthorized: true,
    minVersion: 'TLSv1.2',
  };

  if (typeof customCa === 'string' && customCa.trim().length > 0) {
    sslConfig.ca = customCa.replace(/\\n/g, '\n');
    return sslConfig;
  }

  const supabaseCa = getSupabaseRootCa();
  if (supabaseCa) {
    sslConfig.ca = [...tls.rootCertificates, supabaseCa];
  }

  return sslConfig;
}

/**
 * Builds pg.Pool configuration from environment variables.
 * Throws a sanitized error if DATABASE_URL is missing or malformed.
 */
export function buildPoolConfig(connectionString = process.env.DATABASE_URL) {
  if (!isValidPostgresUri(connectionString)) {
    const error = new Error('Database configuration is missing or invalid.');
    error.code = 'DB_CONFIG_INVALID';
    throw error;
  }

  const maxConnections = Number(process.env.DB_POOL_MAX) || 10;
  const connectionTimeoutMs = Number(process.env.DB_CONNECT_TIMEOUT_MS) || 5000;

  return {
    connectionString: connectionString.trim(),
    ssl: buildSslConfig(),
    max: maxConnections,
    idleTimeoutMillis: 30000,
    connectionTimeoutMillis: connectionTimeoutMs,
  };
}

/**
 * Returns the singleton PostgreSQL connection pool, initializing it lazily.
 */
export function getPool() {
  if (sharedPool) {
    return sharedPool;
  }

  const poolConfig = buildPoolConfig();
  const pool = new Pool(poolConfig);

  pool.on('error', (err) => {
    // Log only non-sensitive error identifiers; never log connection strings or credentials.
    console.error('[VaultTrail DB] Unexpected idle client error:', err?.code || 'UNKNOWN_ERROR');
  });

  sharedPool = pool;
  return sharedPool;
}

/**
 * Verifies PostgreSQL availability by running `SELECT 1` via a pooled client.
 * Accepts an optional pool instance for dependency injection in tests.
 */
export async function testDatabaseConnection(poolOverride = null) {
  const startedAt = Date.now();
  const pool = poolOverride || getPool();
  let client;

  try {
    client = await pool.connect();
    await client.query('SELECT 1 AS ok');
    return {
      connected: true,
      latencyMs: Date.now() - startedAt,
    };
  } finally {
    if (client) {
      client.release();
    }
  }
}

/**
 * Gracefully closes the shared PostgreSQL pool on process shutdown.
 */
export async function closePool() {
  if (sharedPool) {
    const poolToClose = sharedPool;
    sharedPool = null;
    await poolToClose.end();
  }
}
