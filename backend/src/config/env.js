import dotenv from 'dotenv';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const backendRoot = path.resolve(__dirname, '../..');
const envPath = path.join(backendRoot, '.env');

if (fs.existsSync(envPath)) {
  dotenv.config({ path: envPath });
}

/**
 * Validates that a string is a syntactically valid PostgreSQL URI
 * without logging or exposing its contents.
 */
export function isValidPostgresUri(value) {
  if (typeof value !== 'string' || value.trim().length === 0) {
    return false;
  }

  try {
    const parsed = new URL(value.trim());
    const validProtocol = parsed.protocol === 'postgres:' || parsed.protocol === 'postgresql:';
    return validProtocol && Boolean(parsed.hostname);
  } catch {
    return false;
  }
}
