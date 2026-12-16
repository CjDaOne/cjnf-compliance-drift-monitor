# ADR-005: Supabase Realtime CDC + Edge Webhook Alerting

## Status
Accepted

## Context
Operators require immediate notification when critical controls (e.g., File Integrity Monitoring or TLS ciphers) drift out of compliance.

## Decision
Combine browser-side Supabase Realtime subscriptions for active operators with a Supabase Edge Function (`supabase/functions/evaluate-drift`) for out-of-band webhook escalation.

## Consequences
- **Positive:** Sub-second UI updates paired with reliable server-side alerting when no browser session is open.
- **Trade-off:** Webhook consumers must deduplicate alerts using `event_id`.
