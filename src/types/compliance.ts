/**
 * @fileoverview Core domain types for PCI DSS 4.0.1 & NIST SP 800-171 compliance monitoring.
 * @module types/compliance
 */

/** Supported regulatory frameworks mapped by the policy engine. */
export type ComplianceFramework = 'PCI-DSS-4.0.1' | 'NIST-800-171-R2';

/** Evaluation status for an individual control or telemetry check. */
export type ControlStatus = 'PASS' | 'DRIFT_DETECTED' | 'CRITICAL_DRIFT' | 'UNKNOWN';

/** Severity level assigned to configuration drift events. */
export type DriftSeverity = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

/**
 * Represents a single tamper-evident, hash-chained telemetry evidence record
 * stored in PostgreSQL `telemetry_events`.
 */
export interface TelemetryEvidenceRecord {
  /** UUID v4 unique event identifier (idempotency key). */
  id: string;
  /** Tenant organization identifier enforced by PostgreSQL RLS. */
  org_id: string;
  /** Source collector name (e.g., 'aws-config', 'linux-cis-agent', 'vercel-edge'). */
  source: string;
  /** Asset identifier within the Cardholder Data Environment (CDE) or CUI boundary. */
  asset_id: string;
  /** Framework control identifier (e.g., 'PCI-11.5.2', 'NIST-3.4.2'). */
  control_id: string;
  /** Regulatory framework tag. */
  framework: ComplianceFramework;
  /** Evaluated state of the asset against baseline policy. */
  status: ControlStatus;
  /** Sanitized configuration snapshot (must never contain PAN, SAD, or raw secrets). */
  payload: Record<string, unknown>;
  /** SHA-256 hex digest of the preceding record in this tenant's chain ('GENESIS' for index 0). */
  prev_hash: string;
  /** SHA-256 hex digest of canonical(prev_hash + id + org_id + asset_id + control_id + status + payload). */
  record_hash: string;
  /** ISO-8601 UTC timestamp when the telemetry was ingested. */
  created_at: string;
}

/**
 * Result of verifying cryptographic hash-chain integrity across an ordered list of records.
 */
export interface ChainVerificationResult {
  /** True if every record's hash matches recomputation and links cleanly to prev_hash. */
  valid: boolean;
  /** Total number of records inspected. */
  checkedCount: number;
  /** Index of the first tampered or broken link, if `valid` is false. */
  brokenAtIndex?: number;
  /** Human-readable diagnostic message for auditors. */
  reason?: string;
}
