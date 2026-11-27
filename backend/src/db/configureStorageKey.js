import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { createClient } from '@supabase/supabase-js';
import '../config/env.js';
import { DEFAULT_STORAGE_BUCKET, isValidSupabaseServiceKey } from '../config/storage.js';
import { promptHidden } from '../utils/cliPrompt.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const defaultEnvPath = path.resolve(__dirname, '../../.env');

/**
 * Updates only SUPABASE_SERVICE_ROLE_KEY in backend/.env without touching other entries.
 */
export function updateStorageKeyInEnvFile(envFilePath, secretKey) {
  const content = fs.readFileSync(envFilePath, 'utf8');
  const lines = content.split(/\r?\n/);
  let replaced = false;

  const updated = lines.map((line) => {
    if (line.trim().startsWith('SUPABASE_SERVICE_ROLE_KEY=')) {
      replaced = true;
      return `SUPABASE_SERVICE_ROLE_KEY=${secretKey}`;
    }
    return line;
  });

  if (!replaced) {
    updated.push(`SUPABASE_SERVICE_ROLE_KEY=${secretKey}`);
  }

  fs.writeFileSync(envFilePath, updated.join('\n'), 'utf8');
}

export async function runConfigureStorageKey({
  readKeyFn = () =>
    promptHidden('Enter Supabase Storage secret key (sb_secret_... or service_role, hidden): '),
  envFilePath = defaultEnvPath,
  supabaseUrl = process.env.SUPABASE_URL?.trim(),
  bucket = process.env.SUPABASE_STORAGE_BUCKET?.trim() || DEFAULT_STORAGE_BUCKET,
} = {}) {
  if (!supabaseUrl) {
    throw new Error('SUPABASE_URL is not configured in backend/.env.');
  }

  const entered = String((await readKeyFn()) || '').trim();
  if (!isValidSupabaseServiceKey(entered)) {
    throw new Error(
      'Invalid Supabase Storage key format. Expected a valid sb_secret_... key or service_role Compact JWS (>= 32 chars).'
    );
  }

  const client = createClient(supabaseUrl, entered, {
    auth: {
      persistSession: false,
      autoRefreshToken: false,
      detectSessionInUrl: false,
    },
  });

  const { data, error } = await client.storage.getBucket(bucket);
  if (error || !data) {
    throw new Error(
      `Storage bucket verification failed (${error?.message || 'bucket not accessible'}).`
    );
  }

  if (data.public !== false) {
    throw new Error(`Security check failed: bucket "${bucket}" is public.`);
  }

  updateStorageKeyInEnvFile(envFilePath, entered);
  return {
    verified: true,
    bucket: data.name || bucket,
    isPublic: data.public,
    keyLength: entered.length,
  };
}

const isDirectCli =
  Boolean(process.argv[1]) &&
  pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url;

if (isDirectCli) {
  runConfigureStorageKey()
    .then((res) => {
      console.log('Storage verification passed:', {
        bucket: res.bucket,
        isPublic: res.isPublic,
        keyLength: res.keyLength,
      });
      console.log('Updated SUPABASE_SERVICE_ROLE_KEY in backend/.env.');
    })
    .catch((err) => {
      console.error('[VaultTrail Storage Config] Error:', err?.message);
      process.exitCode = 1;
    });
}
