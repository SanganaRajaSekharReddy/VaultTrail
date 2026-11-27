import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import pg from 'pg';
import { parse as parsePgUri } from 'pg-connection-string';
import '../config/env.js';
import { buildSslConfig } from '../config/db.js';
import { promptHidden, promptText } from '../utils/cliPrompt.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const defaultEnvPath = path.resolve(__dirname, '../../.env');

const PLACEHOLDER_TOKENS = new Set([
  'hostname',
  'projectref',
  'project-ref',
  '<project-ref>',
  'your-project-id',
  'your-supabase-host',
  'base',
]);

export function extractProjectRefFromSupabaseUrl(supabaseUrl = process.env.SUPABASE_URL) {
  if (typeof supabaseUrl !== 'string' || !supabaseUrl.trim()) {
    return '';
  }
  try {
    const parsed = new URL(supabaseUrl.trim());
    const match = parsed.hostname.match(/^([a-z0-9]{15,32})\.supabase\.co$/i);
    return match ? match[1].toLowerCase() : '';
  } catch {
    return '';
  }
}

function isPlaceholderValue(value = '') {
  const lower = String(value).trim().toLowerCase();
  if (!lower) return true;
  if (PLACEHOLDER_TOKENS.has(lower)) return true;
  return (
    lower.includes('<project-ref>') ||
    lower.includes('your-project-id') ||
    lower === 'db.<project-ref>.supabase.co' ||
    lower === 'db.projectref.supabase.co'
  );
}

/**
 * Extracts non-secret connection targets (pooler & direct) from DATABASE_URL,
 * automatically recovering from placeholder values in backend/.env using SUPABASE_URL.
 */
export function extractConnectionTargets(
  connectionString = process.env.DATABASE_URL,
  {
    supabaseUrl = process.env.SUPABASE_URL,
    poolerHostOverride = process.env.SUPABASE_POOLER_HOST,
    defaultPoolerRegion = process.env.SUPABASE_REGION || 'ap-southeast-1',
  } = {}
) {
  const fallbackRef = extractProjectRefFromSupabaseUrl(supabaseUrl);

  let parsed = null;
  if (typeof connectionString === 'string' && connectionString.trim()) {
    try {
      parsed = parsePgUri(connectionString.trim());
    } catch {
      parsed = null;
    }
  }

  const rawUser = parsed?.user || '';
  const rawHost = parsed?.host || '';
  const userParts = rawUser.split('.');
  const rawUserRef = userParts.length > 1 ? userParts[1] : '';

  const effectiveRef = !isPlaceholderValue(rawUserRef) ? rawUserRef : fallbackRef;
  if (!effectiveRef && (isPlaceholderValue(rawHost) || !rawUser)) {
    throw new Error(
      'DATABASE_URL contains placeholders or is missing, and SUPABASE_URL could not supply a valid project reference.'
    );
  }

  const resolvedPoolerHost = !isPlaceholderValue(poolerHostOverride)
    ? poolerHostOverride.trim()
    : !isPlaceholderValue(rawHost)
      ? rawHost
      : `aws-1-${defaultPoolerRegion}.pooler.supabase.com`;

  const resolvedPoolerUser =
    !isPlaceholderValue(rawUser) && !isPlaceholderValue(rawUserRef)
      ? rawUser
      : effectiveRef
        ? `postgres.${effectiveRef}`
        : 'postgres';

  const resolvedDirectHost = effectiveRef ? `db.${effectiveRef}.supabase.co` : resolvedPoolerHost;

  return {
    usedFallbackFromSupabaseUrl:
      isPlaceholderValue(rawHost) || isPlaceholderValue(rawUserRef),
    projectRef: effectiveRef || '',
    direct: {
      host: resolvedDirectHost,
      port: 5432,
      database:
        parsed?.database && !isPlaceholderValue(parsed.database) ? parsed.database : 'postgres',
      user: 'postgres',
    },
    pooler: {
      host: resolvedPoolerHost,
      port: Number(parsed?.port) || 5432,
      database:
        parsed?.database && !isPlaceholderValue(parsed.database) ? parsed.database : 'postgres',
      user: resolvedPoolerUser,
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
      host,
      port,
      user,
      status: 'PASS',
      startedUtc,
      utcTimestamp: new Date().toISOString(),
    };
  } catch (err) {
    return {
      label,
      host,
      port,
      user,
      status: 'FAIL',
      startedUtc,
      utcTimestamp: new Date().toISOString(),
      code: err?.code || err?.errno || 'UNKNOWN',
      message: String(err?.message || '').replace(
        /(postgres(?:ql)?:\/\/)[^@\s]+@/gi,
        '$1***:***@'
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
  readPoolerHostFn = (defaultHost) =>
    promptText(
      `Session Pooler host from Supabase Connect panel [Enter for ${defaultHost}]: `
    ),
  envFilePath = defaultEnvPath,
  ClientClass = pg.Client,
} = {}) {
  const targets = extractConnectionTargets();

  console.log('Resolved Supabase targets:');
  console.log(`  DIRECT : ${targets.direct.user}@${targets.direct.host}:${targets.direct.port}/${targets.direct.database}`);
  console.log(`  POOLER : ${targets.pooler.user}@${targets.pooler.host}:${targets.pooler.port}/${targets.pooler.database}`);
  if (targets.usedFallbackFromSupabaseUrl) {
    console.log(
      '  NOTE   : Replaced placeholder DATABASE_URL host/user in memory using SUPABASE_URL project ref.'
    );
  }

  let poolerHost = targets.pooler.host;
  if (typeof readPoolerHostFn === 'function') {
    const enteredHost = String((await readPoolerHostFn(targets.pooler.host)) || '').trim();
    if (enteredHost) {
      poolerHost = enteredHost;
    }
  }

  const password = await readPasswordFn();
  if (!password) {
    throw new Error('Password input was empty.');
  }

  const sslConfig = buildSslConfig();
  const effectivePooler = { ...targets.pooler, host: poolerHost };

  const directResult = await testEndpointWithSeparateParams(
    'DIRECT_CONNECTION',
    { ...targets.direct, password },
    { ClientClass, sslConfig }
  );

  const poolerResult = await testEndpointWithSeparateParams(
    'SESSION_POOLER',
    { ...effectivePooler, password },
    { ClientClass, sslConfig }
  );

  let updatedTarget = null;
  if (poolerResult.status === 'PASS') {
    updateDatabaseUrlInEnvFile(
      envFilePath,
      buildSafeDatabaseUri({ ...effectivePooler, password })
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
