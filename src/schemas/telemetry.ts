/**
 * @fileoverview Runtime boundary validation schemas using Zod.
 * Enforces strict input sanitization and blocks accidental Cardholder Data (PAN)
 * ingestion in compliance with PCI DSS 4.0.1 Requirement 3.
 * @module schemas/telemetry
 */

import { z } from 'zod';

/**
 * Regex heuristic to detect unmasked 13-to-19 digit Primary Account Numbers (PAN).
 * Prevents raw cardholder data from ever entering telemetry logs.
 */
const POTENTIAL_PAN_REGEX = /\b(?:\d[ -]*?){13,19}\b/;

/**
 * Recursively inspects payload values to ensure no raw PAN or private key headers
 * are accidentally transmitted by collector agents.
 *
 * @param value - Unknown JSON value to inspect
 * @returns True if payload appears free of raw PANs and PEM private keys
 */
export function containsNoSensitiveData(value: unknown): boolean {
  if (typeof value === 'string') {
    if (value.includes('BEGIN PRIVATE KEY') || value.includes('BEGIN RSA PRIVATE KEY')) {
      return false;
    }
    const digitsOnly = value.replace(/[^\d]/g, '');
    if (digitsOnly.length >= 13 && digitsOnly.length <= 19 && POTENTIAL_PAN_REGEX.test(value)) {
      return false;
    }
    return true;
  }
  if (Array.isArray(value)) {
    return value.every(containsNoSensitiveData);
  }
  if (value !== null && typeof value === 'object') {
    return Object.values(value).every(containsNoSensitiveData);
  }
  return true;
}

/**
 * Inbound telemetry payload schema validated at the Vercel Edge ingestion boundary
 * before writing to Supabase.
 */
export const InboundTelemetrySchema = z.object({
  event_id: z.string().uuid('event_id must be a valid UUID v4 for idempotency'),
  org_id: z.string().uuid('org_id must be a valid organization UUID'),
  source: z.string().min(2).max(64).regex(/^[a-z0-9-]+$/i),
  asset_id: z.string().min(2).max(128),
  control_id: z.string().min(3).max(32),
  framework: z.enum(['PCI-DSS-4.0.1', 'NIST-800-171-R2']),
  observed_state: z
    .record(z.unknown())
    .refine(containsNoSensitiveData, {
      message: 'Payload rejected: potential unmasked PAN or private key material detected (PCI DSS Req 3).',
    }),
  expected_state: z
    .record(z.unknown())
    .refine(containsNoSensitiveData, {
      message: 'Expected state rejected: potential sensitive material detected.',
    }),
  timestamp: z.string().datetime({ offset: true }),
});

export type InboundTelemetryInput = z.infer<typeof InboundTelemetrySchema>;
