import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import pg from 'pg';
import { parse as parsePgUri } from 'pg-connection-string';
import '../config/env.js';
import { buildSslConfig } from '../config/db.js';
import { promptHidden } from '../utils/cliPrompt.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const defaultEnvPath = path.resolve(__dirname, '../../.env');

/**
 * Extracts non-secret connection targets (pooler & direct) from existing DATABASE_URL.
 */
export function extractConnectionTargets(connectionString = process.env.DATABASE_URL) {
  if (typeof connectionString !== 'string' || !connectionString.trim()) {
    throw new Error('DATABASE_URL is not configured.');
  }

  const parsed = parsePgUri(connectionString.trim());
  if (!parsed.user || !parsed.host) {
    throw new Error('DATABASE_URL is missing user or host.');
  }

  const parts = parsed.user.split('.');
  const projectRef = parts.length > 1 ? parts[1] : '';
  const directHost = projectRef ? `db.${projectRef}.supabase.co` : parsed.host;

  return {
    direct: {
      host: directHost,
      port: 5432,
      database: parsed.database || 'postgres',
      user: 'postgres',
    },
    pooler: {
      host: parsed.host,
      port: Number(parsed.port) || 5432,
      database: parsed.database || 'postgres',
      user: parsed.user,
    },
  };
}

/**
 * Builds a properly URL-encoded PostgreSQL connection URI from separate parameters.
 */
export function buildSafeDatabaseUri({ host, port, database, user, password }) {
  const encodedUser = encodeURIComponent(user);
  const encodedPass = encodeURIComponent(password);
  const safeDb = encodeURIComponent(database || 'postgres');
  return `postgresql://${encodedUser}:${encodedPass}@${host}:${port}/${safeDb}`;
}

/**
 * Tests PostgreSQL authentication using separate parameters and strict TLS.
 */
export async function testEndpointWithSeparateParams(
  label,
  { host, port, database, user, password },
  { ClientClass = pg.Client, sslConfig = buildSslConfig() } = {}
) {
  const startedUtc = new Date().toISOString();
  const client = new ClientClass({
    host,
    port,
    database,
    user,
    password,
    ssl: sslConfig,
    connectionTimeoutMillis: 8000,
  });

  try {
    await client.connect();
    await client.query('SELECT 1 AS ok');
    return {
      label,
      status: 'PASS',
      startedUtc,
      utcTimestamp: new Date().toISOString(),
    };
  } catch (err) {
    return {
      label,
      status: 'FAIL',
      startedUtc,
      utcTimestamp: new Date().toISOString(),
      code: err?.code || err?.errno || 'UNKNOWN',
      message: String(err?.message || '').replace(
        /db\.[^.]+\.supabase\.co/gi,
        'db.<project-ref>.supabase.co'
      ),
    };
  } finally {
    try {
      await client.end();
    } catch {
      // Ignore cleanup errors on failed connections.
    }
  }
}

/**
 * Updates only the DATABASE_URL line in backend/.env without altering other entries.
 */
export function updateDatabaseUrlInEnvFile(envFilePath, newUri) {
  const content = fs.readFileSync(envFilePath, 'utf8');
  const lines = content.split(/\r?\n/);
  let replaced = false;

  const updated = lines.map((line) => {
    if (line.trim().startsWith('DATABASE_URL=')) {
      replaced = true;
      return `DATABASE_URL=${newUri}`;
    }
    return line;
  });

  if (!replaced) {
    updated.push(`DATABASE_URL=${newUri}`);
  }

  fs.writeFileSync(envFilePath, updated.join('\n'), 'utf8');
}

export async function runInteractiveDbParamTest({
  readPasswordFn = () => promptHidden('Enter Supabase Database Password (hidden): '),
  envFilePath = defaultEnvPath,
  ClientClass = pg.Client,
} = {}) {
  const targets = extractConnectionTargets();
  const password = await readPasswordFn();
  if (!password) {
    throw new Error('Password input was empty.');
  }

  const sslConfig = buildSslConfig();

  const directResult = await testEndpointWithSeparateParams(
    'DIRECT_CONNECTION',
    { ...targets.direct, password },
    { ClientClass, sslConfig }
  );

  const poolerResult = await testEndpointWithSeparateParams(
    'SESSION_POOLER',
    { ...targets.pooler, password },
    { ClientClass, sslConfig }
  );

  let updatedTarget = null;
  if (poolerResult.status === 'PASS') {
    updateDatabaseUrlInEnvFile(
      envFilePath,
      buildSafeDatabaseUri({ ...targets.pooler, password })
    );
    updatedTarget = 'SESSION_POOLER';
  } else if (directResult.status === 'PASS') {
    updateDatabaseUrlInEnvFile(
      envFilePath,
      buildSafeDatabaseUri({ ...targets.direct, password })
    );
    updatedTarget = 'DIRECT_CONNECTION';
  }

  return { directResult, poolerResult, updatedTarget };
}

const isDirectCli =
  Boolean(process.argv[1]) &&
  pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url;

if (isDirectCli) {
  runInteractiveDbParamTest()
    .then((res) => {
      console.log('DIRECT:', res.directResult);
      console.log('POOLER:', res.poolerResult);
      if (res.updatedTarget) {
        console.log(`Updated DATABASE_URL in backend/.env using ${res.updatedTarget}.`);
      } else {
        console.error('Both endpoints failed. backend/.env was NOT modified.');
        process.exitCode = 1;
      }
    })
    .catch((err) => {
      console.error('[VaultTrail DB Test] Error:', err?.message);
      process.exitCode = 1;
    });
}
