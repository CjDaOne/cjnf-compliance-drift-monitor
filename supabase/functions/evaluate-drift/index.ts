/**
 * @fileoverview Supabase Edge Function (Deno) for asynchronous drift alerting.
 * Triggered via Database Webhook when a row with `status != 'PASS'` is inserted
 * into `telemetry_events`.
 */

import { serve } from 'https://deno.land/std@0.224.0/http/server.ts';

serve(async (req: Request) => {
  if (req.method !== 'POST') {
    return new Response('Method Not Allowed', { status: 405 });
  }

  const payload = await req.json();
  const record = payload?.record;

  if (!record || record.status === 'PASS') {
    return new Response(JSON.stringify({ skipped: true }), {
      headers: { 'Content-Type': 'application/json' },
    });
  }

  // Hook point for Slack / PagerDuty / SIEM webhook fan-out
  console.warn(
    `[DRIFT ALERT] org=${record.org_id} control=${record.control_id} asset=${record.asset_id} status=${record.status}`
  );

  return new Response(
    JSON.stringify({
      alert_dispatched: true,
      event_id: record.id,
      control_id: record.control_id,
    }),
    { headers: { 'Content-Type': 'application/json' } }
  );
});
