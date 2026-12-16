/**
 * @fileoverview Deterministic SHA-256 hash-chaining and audit log verification engine.
 * Satisfies PCI DSS 4.0.1 Requirement 10.3.4 (audit logs protected from destruction/modification)
 * and NIST SP 800-171 3.3.8 (protect audit information from unauthorized modification).
 * @module lib/hashChain
 */

import type { ChainVerificationResult, TelemetryEvidenceRecord } from '../types/compliance';

/**
 * Recursively sorts object keys so `JSON.stringify` produces a deterministic canonical string
 * regardless of property insertion order across Node, Deno, and Browser runtimes.
 *
 * @param value - Any JSON-serializable value
 * @returns Canonicalized value with lexicographically sorted object keys
 */
export function canonicalize(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(canonicalize);
  }
  if (value !== null && typeof value === 'object') {
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      sorted[key] = canonicalize((value as Record<string, unknown>)[key]);
    }
    return sorted;
  }
  return value;
}

/**
 * Computes a lowercase hex SHA-256 digest using the standard Web Crypto API
 * (works identically in modern browsers, Vercel Edge, Deno, and Node 20+).
 *
 * @param input - UTF-8 string to hash
 * @returns 64-character lowercase hexadecimal SHA-256 digest
 */
export async function sha256Hex(input: string): Promise<string> {
  const encoder = new TextEncoder();
  const data = encoder.encode(input);
  const hashBuffer = await crypto.subtle.digest('SHA-256', data);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  return hashArray.map((b) => b.toString(16).padStart(2, '0')).join('');
}

/**
 * Computes the deterministic chain hash for a telemetry evidence record.
 *
 * @param fields - Core immutable fields of the telemetry record
 * @returns 64-character hex SHA-256 digest linking `prev_hash` to this record
 */
export async function computeRecordHash(fields: {
  prev_hash: string;
  id: string;
  org_id: string;
  asset_id: string;
  control_id: string;
  status: string;
  payload: Record<string, unknown>;
}): Promise<string> {
  const canonicalPayload = JSON.stringify({
    prev_hash: fields.prev_hash,
    id: fields.id,
    org_id: fields.org_id,
    asset_id: fields.asset_id,
    control_id: fields.control_id,
    status: fields.status,
    payload: canonicalize(fields.payload),
  });
  return sha256Hex(canonicalPayload);
}

/**
 * Verifies an ordered sequence of telemetry records (oldest to newest) to prove
 * no records were altered, deleted, or reordered since ingestion.
 *
 * @param records - Chronologically ordered array of `TelemetryEvidenceRecord`
 * @returns Verification verdict with exact failure index if tampering is detected
 */
export async function verifyHashChain(
  records: TelemetryEvidenceRecord[]
): Promise<ChainVerificationResult> {
  if (records.length === 0) {
    return { valid: true, checkedCount: 0 };
  }

  for (let i = 0; i < records.length; i++) {
    const current = records[i];
    const expectedPrevHash = i === 0 ? 'GENESIS' : records[i - 1].record_hash;

    if (current.prev_hash !== expectedPrevHash) {
      return {
        valid: false,
        checkedCount: i + 1,
        brokenAtIndex: i,
        reason: `Broken chain link at index ${i} (id=${current.id}): expected prev_hash=${expectedPrevHash}, got ${current.prev_hash}`,
      };
    }

    const recomputed = await computeRecordHash({
      prev_hash: current.prev_hash,
      id: current.id,
      org_id: current.org_id,
      asset_id: current.asset_id,
      control_id: current.control_id,
      status: current.status,
      payload: current.payload,
    });

    if (recomputed !== current.record_hash) {
      return {
        valid: false,
        checkedCount: i + 1,
        brokenAtIndex: i,
        reason: `Payload tamper detected at index ${i} (id=${current.id}): stored hash does not match canonical recomputation.`,
      };
    }
  }

  return { valid: true, checkedCount: records.length };
}
