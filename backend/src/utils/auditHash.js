import crypto from 'node:crypto';

export const GENESIS_HASH = '0'.repeat(64);

/**
 * Recursively sorts object keys so JSON serialization is deterministic
 * across PostgreSQL JSONB key reordering.
 */
export function canonicalizeValue(value) {
  if (value === null || typeof value !== 'object') {
    return value;
  }

  if (Array.isArray(value)) {
    return value.map((item) => canonicalizeValue(item));
  }

  const sorted = {};
  for (const key of Object.keys(value).sort()) {
    if (value[key] !== undefined) {
      sorted[key] = canonicalizeValue(value[key]);
    }
  }
  return sorted;
}

/**
 * Computes deterministic SHA-256 entry_hash linking an audit event to previous_hash.
 */
export function computeAuditEntryHash({
  previousHash,
  createdAt,
  actorId = null,
  actorRole = null,
  action,
  resourceType,
  resourceId = null,
  status,
  metadata = {},
}) {
  const createdIso =
    createdAt instanceof Date ? createdAt.toISOString() : new Date(createdAt).toISOString();

  const canonicalPayload = JSON.stringify([
    String(previousHash || GENESIS_HASH),
    createdIso,
    actorId || null,
    actorRole || null,
    String(action || ''),
    String(resourceType || ''),
    resourceId || null,
    String(status || ''),
    canonicalizeValue(metadata && typeof metadata === 'object' ? metadata : {}),
  ]);

  return crypto.createHash('sha256').update(canonicalPayload, 'utf8').digest('hex');
}

function timingSafeHexEquals(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  return bufA.length === bufB.length && crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Walks an ordered list of audit log entries and verifies both
 * previous_hash linkage and recomputed SHA-256 entry_hash digests.
 */
export function verifyAuditLogChain(entries = []) {
  const verifiedAt = new Date().toISOString();

  if (!Array.isArray(entries) || entries.length === 0) {
    return {
      integrity: 'verified',
      valid: true,
      totalEntries: 0,
      verifiedCount: 0,
      brokenAt: null,
      verifiedAt,
    };
  }

  let expectedPreviousHash = GENESIS_HASH;

  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i];

    if (!timingSafeHexEquals(entry.previousHash, expectedPreviousHash)) {
      return {
        integrity: 'tampered',
        valid: false,
        totalEntries: entries.length,
        verifiedCount: i,
        brokenAt: {
          id: entry.id,
          sequenceNo: entry.sequenceNo ?? i + 1,
          reason: 'BROKEN_CHAIN_LINK',
          expectedPreviousHash,
          actualPreviousHash: entry.previousHash,
        },
        verifiedAt,
      };
    }

    const expectedEntryHash = computeAuditEntryHash({
      previousHash: entry.previousHash,
      createdAt: entry.createdAt,
      actorId: entry.actorId,
      actorRole: entry.actorRole,
      action: entry.action,
      resourceType: entry.resourceType,
      resourceId: entry.resourceId,
      status: entry.status,
      metadata: entry.metadata,
    });

    if (!timingSafeHexEquals(entry.entryHash, expectedEntryHash)) {
      return {
        integrity: 'tampered',
        valid: false,
        totalEntries: entries.length,
        verifiedCount: i,
        brokenAt: {
          id: entry.id,
          sequenceNo: entry.sequenceNo ?? i + 1,
          reason: 'ENTRY_HASH_MISMATCH',
          expectedEntryHash,
          actualEntryHash: entry.entryHash,
        },
        verifiedAt,
      };
    }

    expectedPreviousHash = entry.entryHash;
  }

  return {
    integrity: 'verified',
    valid: true,
    totalEntries: entries.length,
    verifiedCount: entries.length,
    brokenAt: null,
    verifiedAt,
  };
}
