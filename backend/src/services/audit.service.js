import { appendAuditLog } from '../repositories/audit.repository.js';

const SENSITIVE_META_KEYS = new Set([
  'password',
  'passwordhash',
  'password_hash',
  'token',
  'rawtoken',
  'jwt',
  'secret',
  'jwt_secret',
  'authorization',
  'cookie',
  'service_role_key',
  'database_url',
]);

/**
 * Strips any sensitive credential keys before persisting audit metadata.
 */
export function sanitizeAuditMetadata(metadata) {
  if (!metadata || typeof metadata !== 'object' || Array.isArray(metadata)) {
    return {};
  }

  const cleaned = {};
  for (const [key, value] of Object.entries(metadata)) {
    if (SENSITIVE_META_KEYS.has(key.toLowerCase())) {
      continue;
    }
    if (value && typeof value === 'object' && !Array.isArray(value)) {
      cleaned[key] = sanitizeAuditMetadata(value);
    } else if (value !== undefined) {
      cleaned[key] = value;
    }
  }
  return cleaned;
}

/**
 * Records an audit log entry safely without exposing secrets or breaking callers
 * if audit persistence encounters a transient database issue.
 */
export async function safeRecordAuditEvent(appendFn = appendAuditLog, event = {}) {
  try {
    return await appendFn({
      ...event,
      metadata: sanitizeAuditMetadata(event.metadata),
    });
  } catch (err) {
    console.error('[VaultTrail Audit] Failed to record audit entry:', err?.code || 'AUDIT_ERROR');
    return null;
  }
}

/**
 * Analyzes ordered audit entries and chain verification status to detect
 * brute-force login bursts, account lockouts, RBAC/IDOR probing, and tampering.
 */
export function detectSuspiciousActivity(entries = [], chainVerification = null) {
  const alerts = [];
  const now = Date.now();
  const window15m = 15 * 60 * 1000;

  if (chainVerification && chainVerification.valid === false) {
    alerts.push({
      id: 'alert-audit-tamper',
      severity: 'CRITICAL',
      type: 'AUDIT_CHAIN_TAMPERED',
      message: `Hash chain verification failed at sequence #${chainVerification.brokenAt?.sequenceNo ?? 'unknown'} (${chainVerification.brokenAt?.reason || 'TAMPERED'}).`,
      timestamp: chainVerification.verifiedAt || new Date().toISOString(),
    });
  }

  const failedLoginsByKey = new Map();
  const deniedEventsByKey = new Map();

  let failedLoginCount24h = 0;
  let lockoutCount = 0;
  let deniedCount24h = 0;
  let integrityMismatchCount = 0;

  for (const entry of entries) {
    const ts = Date.parse(entry.createdAt);
    const within24h = Number.isFinite(ts) && now - ts <= 24 * 60 * 60 * 1000;
    const within15m = Number.isFinite(ts) && now - ts <= window15m;
    const actorOrIp = entry.ipAddress || entry.actorId || 'unknown';

    if (entry.action === 'LOGIN_FAILED') {
      if (within24h) failedLoginCount24h += 1;
      if (within15m) {
        failedLoginsByKey.set(actorOrIp, (failedLoginsByKey.get(actorOrIp) || 0) + 1);
      }
    }

    if (entry.action === 'ACCOUNT_LOCKED') {
      lockoutCount += 1;
      alerts.push({
        id: `alert-lockout-${entry.id}`,
        severity: 'HIGH',
        type: 'ACCOUNT_LOCKOUT',
        message: `Account locked after repeated failed login attempts (resource ${entry.resourceId || 'unknown'}).`,
        timestamp: entry.createdAt,
      });
    }

    if (entry.action === 'DOCUMENT_INTEGRITY_FAILED') {
      integrityMismatchCount += 1;
      alerts.push({
        id: `alert-doc-integrity-${entry.id}`,
        severity: 'CRITICAL',
        type: 'DOCUMENT_HASH_MISMATCH',
        message: `Stored SHA-256 mismatch detected for document ${entry.resourceId || 'unknown'}.`,
        timestamp: entry.createdAt,
      });
    }

    if (entry.status === 'DENIED') {
      if (within24h) deniedCount24h += 1;
      if (within15m) {
        deniedEventsByKey.set(actorOrIp, (deniedEventsByKey.get(actorOrIp) || 0) + 1);
      }
    }
  }

  for (const [source, count] of failedLoginsByKey.entries()) {
    if (count >= 3) {
      alerts.push({
        id: `alert-bruteforce-${source}`,
        severity: 'HIGH',
        type: 'BRUTE_FORCE_SUSPECTED',
        message: `${count} failed login attempts detected from source "${source}" within 15 minutes.`,
        timestamp: new Date().toISOString(),
      });
    }
  }

  for (const [source, count] of deniedEventsByKey.entries()) {
    if (count >= 3) {
      alerts.push({
        id: `alert-probing-${source}`,
        severity: 'MEDIUM',
        type: 'UNAUTHORIZED_PROBING',
        message: `${count} denied access attempts (RBAC/IDOR/Share) from "${source}" within 15 minutes.`,
        timestamp: new Date().toISOString(),
      });
    }
  }

  return {
    metrics: {
      totalAuditEntries: entries.length,
      failedLoginCount24h,
      lockoutCount,
      deniedCount24h,
      integrityMismatchCount,
      alertCount: alerts.length,
    },
    alerts,
  };
}
