/**
 * @fileoverview Vercel Edge Function for authenticated, HMAC-verified telemetry ingestion.
 * Validates HMAC-SHA256 signatures, enforces Zod schema boundaries (blocking raw PANs),
 * evaluates configuration drift, computes the SHA-256 hash chain link, and inserts
 * into Supabase PostgreSQL.
 * @module api/ingest/telemetry
 */

import { createClient } from '@supabase/supabase-js';
import { InboundTelemetrySchema } from '../../src/schemas/telemetry';
import { evaluateConfigurationDrift } from '../../src/lib/driftEvaluator';
import { computeRecordHash, sha256Hex } from '../../src/lib/hashChain';

export const config = {
  runtime: 'edge',
};

/**
 * Constant-time string comparison to prevent timing attacks on HMAC signatures.
 */
function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let mismatch = 0;
  for (let i = 0; i < a.length; i++) {
    mismatch |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return mismatch === 0;
}

/**
 * Computes HMAC-SHA256 hex digest using Web Crypto API.
 */
async function computeHmacHex(secret: string, message: string): Promise<string> {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(message));
  return Array.from(new Uint8Array(sig))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export default async function handler(req: Request): Promise<Response> {
  if (req.method !== 'POST') {
    return new Response(JSON.stringify({ error: 'Method Not Allowed' }), {
      status: 405,
      headers: { 'Content-Type': 'application/json' },
    });
  }

  const hmacSecret = process.env.INGEST_HMAC_SECRET;
  const supabaseUrl = process.env.VITE_SUPABASE_URL;
  const serviceRoleKey = process.env.SUPABASE_SERVICE_ROLE_KEY;

  if (!hmacSecret || !supabaseUrl || !serviceRoleKey) {
    return new Response(JSON.stringify({ error: 'Server ingestion environment misconfigured' }), {
      status: 500,
      headers: { 'Content-Type': 'application/json' },
    });
  }

  const rawBody = await req.text();
  const providedSig = req.headers.get('x-signature-sha256') ?? '';
  const expectedSig = await computeHmacHex(hmacSecret, rawBody);

  if (!timingSafeEqual(providedSig, expectedSig)) {
    return new Response(JSON.stringify({ error: 'Invalid HMAC signature' }), {
      status: 401,
      headers: { 'Content-Type': 'application/json' },
    });
  }

  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(rawBody);
  } catch {
    return new Response(JSON.stringify({ error: 'Malformed JSON body' }), {
      status: 400,
      headers: { 'Content-Type': 'application/json' },
    });
  }

  const validation = InboundTelemetrySchema.safeParse(parsedJson);
  if (!validation.success) {
    return new Response(
      JSON.stringify({
        error: 'Schema validation failed',
        details: validation.error.flatten(),
      }),
      { status: 422, headers: { 'Content-Type': 'application/json' } }
    );
  }

  const input = validation.data;
  const evaluation = evaluateConfigurationDrift(
    input.control_id,
    input.observed_state,
    input.expected_state
  );

  const supabaseAdmin = createClient(supabaseUrl, serviceRoleKey, {
    auth: { persistSession: false },
  });

  // Fetch latest chain hash for this organization
  const { data: latestRows } = await supabaseAdmin
    .from('telemetry_events')
    .select('record_hash')
    .eq('org_id', input.org_id)
    .order('created_at', { ascending: false })
    .limit(1);

  const prevHash = latestRows && latestRows.length > 0 ? latestRows[0].record_hash : 'GENESIS';

  const payload = {
    observed_state: input.observed_state,
    expected_state: input.expected_state,
    drifted_keys: evaluation.driftedKeys,
    summary: evaluation.summary,
  };

  const recordHash = await computeRecordHash({
    prev_hash: prevHash,
    id: input.event_id,
    org_id: input.org_id,
    asset_id: input.asset_id,
    control_id: input.control_id,
    status: evaluation.status,
    payload,
  });

  const { error: insertError } = await supabaseAdmin.from('telemetry_events').insert({
    id: input.event_id,
    org_id: input.org_id,
    source: input.source,
    asset_id: input.asset_id,
    control_id: input.control_id,
    framework: input.framework,
    status: evaluation.status,
    payload,
    prev_hash: prevHash,
    record_hash: recordHash,
    created_at: input.timestamp,
  });

  if (insertError) {
    return new Response(JSON.stringify({ error: insertError.message }), {
      status: 409,
      headers: { 'Content-Type': 'application/json' },
    });
  }

  return new Response(
    JSON.stringify({
      accepted: true,
      event_id: input.event_id,
      status: evaluation.status,
      record_hash: recordHash,
      request_digest: await sha256Hex(rawBody),
    }),
    { status: 201, headers: { 'Content-Type': 'application/json' } }
  );
}
