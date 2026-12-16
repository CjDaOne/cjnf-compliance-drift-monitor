/**
 * @fileoverview Deterministic Policy-as-Code drift evaluation engine.
 * Compares observed asset configuration states against hardened baselines for
 * PCI DSS 4.0.1 and NIST SP 800-171 controls.
 * @module lib/driftEvaluator
 */

import type { ControlStatus, DriftSeverity } from '../types/compliance';

export interface DriftEvaluationOutput {
  status: ControlStatus;
  severity: DriftSeverity;
  driftedKeys: string[];
  summary: string;
}

/**
 * Evaluates observed configuration key-values against expected baseline values.
 * Any missing key or value mismatch triggers a deterministic drift finding.
 *
 * @param controlId - Compliance control ID (e.g., 'PCI-11.5.2', 'PCI-2.2.1', 'NIST-3.4.2')
 * @param observed - Current runtime configuration state reported by collector
 * @param expected - Approved baseline configuration state
 * @returns Structured drift evaluation verdict
 */
export function evaluateConfigurationDrift(
  controlId: string,
  observed: Record<string, unknown>,
  expected: Record<string, unknown>
): DriftEvaluationOutput {
  const driftedKeys: string[] = [];

  for (const [key, expectedVal] of Object.entries(expected)) {
    const observedVal = observed[key];
    if (JSON.stringify(observedVal) !== JSON.stringify(expectedVal)) {
      driftedKeys.push(key);
    }
  }

  if (driftedKeys.length === 0) {
    return {
      status: 'PASS',
      severity: 'LOW',
      driftedKeys: [],
      summary: `Control ${controlId} matches approved baseline.`,
    };
  }

  // Controls touching network segmentation, FIM, TLS, or MFA escalate immediately to CRITICAL
  const criticalPrefixes = ['PCI-1.', 'PCI-4.', 'PCI-8.', 'PCI-10.', 'PCI-11.', 'NIST-3.1.', 'NIST-3.5.', 'NIST-3.13.'];
  const isCriticalControl = criticalPrefixes.some((prefix) => controlId.startsWith(prefix));

  return {
    status: isCriticalControl ? 'CRITICAL_DRIFT' : 'DRIFT_DETECTED',
    severity: isCriticalControl ? 'CRITICAL' : 'HIGH',
    driftedKeys,
    summary: `Control ${controlId} drifted on ${driftedKeys.length} parameter(s): ${driftedKeys.join(', ')}`,
  };
}
