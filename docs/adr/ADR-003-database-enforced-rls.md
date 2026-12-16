# ADR-003: Database-Enforced Row-Level Security (RLS) with JWT `org_id` Claims

## Status
Accepted

## Context
Multi-tenant SaaS compliance dashboards risk cross-tenant data leakage if authorization is enforced solely in application middleware.

## Decision
Enable PostgreSQL Row-Level Security (`ENABLE ROW LEVEL SECURITY`) on all tenant tables and scope `SELECT` policies directly to `(auth.jwt() ->> 'org_id')::UUID`.

## Consequences
- **Positive:** Even direct PostgREST or Supabase Realtime subscriptions cannot read another organization's evidence records.
- **Trade-off:** Administrative ingestion uses `SUPABASE_SERVICE_ROLE_KEY` strictly inside server-side Vercel Edge Functions.
