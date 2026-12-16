/**
 * @fileoverview Automated unit & security verification tests for hash-chaining,
 * PCI DSS PAN boundary filtering, and deterministic drift detection.
 */

import { describe, expect, it } from 'vitest';
import { computeRecordHash, verifyHashChain } from '../lib/hashChain';
import { evaluateConfigurationDrift } from '../lib/driftEvaluator';
import { containsNoSensitiveData, InboundTelemetrySchema } from '../schemas/telemetry';
import type { TelemetryEvidenceRecord } from '../types/compliance';

describe('SHA-256 Hash Chain Audit Integrity (PCI DSS 10.3.4)', () => {
  it('validates an intact multi-block chain and detects single-bit tampering', async () => {
    const orgId = '00000000-0000-4000-8000-000000000001';

    const block1Base = {
      prev_hash: 'GENESIS',
      id: '11111111-1111-4111-8111-111111111111',
      org_id: orgId,
      asset_id: 'firewall-01',
      control_id: 'PCI-1.2.1',
      status: 'PASS' as const,
      payload: { default_deny: true },
    };
    const hash1 = await computeRecordHash(block1Base);

    const block2Base = {
      prev_hash: hash1,
      id: '22222222-2222-4222-8222-222222222222',
      org_id: orgId,
      asset_id: 'firewall-01',
      control_id: 'PCI-1.2.1',
      status: 'CRITICAL_DRIFT' as const,
      payload: { default_deny: false },
    };
    const hash2 = await computeRecordHash(block2Base);

    const chain: TelemetryEvidenceRecord[] = [
      {
        ...block1Base,
        source: 'fw-agent',
        framework: 'PCI-DSS-4.0.1',
        record_hash: hash1,
        created_at: '2026-12-15T12:00:00Z',
      },
      {
        ...block2Base,
        source: 'fw-agent',
        framework: 'PCI-DSS-4.0.1',
        record_hash: hash2,
        created_at: '2026-12-15T12:05:00Z',
      },
    ];

    const validVerdict = await verifyHashChain(chain);
    expect(validVerdict.valid).toBe(true);
    expect(validVerdict.checkedCount).toBe(2);

    // Tamper with block 1 payload
    const tamperedChain = structuredClone(chain);
    tamperedChain[0].payload = { default_deny: false };

    const tamperVerdict = await verifyHashChain(tamperedChain);
    expect(tamperVerdict.valid).toBe(false);
    expect(tamperVerdict.brokenAtIndex).toBe(0);
  });
});

describe('PCI DSS Requirement 3 PAN & Secret Boundary Guard', () => {
  it('blocks payloads containing unmasked 16-digit PANs or PEM keys', () => {
    expect(containsNoSensitiveData({ note: '4532 0151 1283 0366' })).toBe(false);
    expect(containsNoSensitiveData({ key: '-----BEGIN PRIVATE KEY-----' })).toBe(false);
    expect(containsNoSensitiveData({ masked_pan: '4532XXXXXXXX0366', tls: '1.3' })).toBe(true);
  });

  it('rejects inbound telemetry containing raw cardholder numbers', () => {
    const res = InboundTelemetrySchema.safeParse({
      event_id: '33333333-3333-4333-8333-333333333333',
      org_id: '00000000-0000-4000-8000-000000000001',
      source: 'pos-agent',
      asset_id: 'pos-term-04',
      control_id: 'PCI-3.3.1',
      framework: 'PCI-DSS-4.0.1',
      observed_state: { sample_log: '4111111111111111' },
      expected_state: { sample_log: 'REDACTED' },
      timestamp: '2026-12-15T12:10:00Z',
    });
    expect(res.success).toBe(false);
  });
});

describe('Deterministic Configuration Drift Evaluator', () => {
  it('flags critical drift on PCI-11.5.2 FIM changes', () => {
    const verdict = evaluateConfigurationDrift(
      'PCI-11.5.2',
      { fim_enabled: false, hash_algo: 'SHA-256' },
      { fim_enabled: true, hash_algo: 'SHA-256' }
    );
    expect(verdict.status).toBe('CRITICAL_DRIFT');
    expect(verdict.driftedKeys).toEqual(['fim_enabled']);
  });
});
