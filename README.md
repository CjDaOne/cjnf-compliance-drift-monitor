# Compliance & Configuration Drift Monitor (PCI DSS 4.0.1 & NIST SP 800-171)

Production-ready proof-of-concept and reference architecture for continuous compliance monitoring, cryptographic audit logging, and configuration drift detection built on **React 18 + Vite + TypeScript**, **Vercel Edge**, and **Supabase PostgreSQL**.

## Architecture & Security Highlights

- **Tamper-Evident Audit Ledger (PCI DSS 10.3.4 / NIST 800-171 3.3.8):** Every telemetry record is canonicalized and SHA-256 hash-chained (`prev_hash` -> `record_hash`) and guarded at the database layer by an append-only `BEFORE UPDATE OR DELETE` PostgreSQL trigger.
- **Cardholder Data Boundary Guard (PCI DSS Req 3):** Inbound telemetry passes through strict Zod runtime schemas (`src/schemas/telemetry.ts`) that inspect payloads recursively and reject unmasked Primary Account Numbers (PANs) or private key blocks before persistence.
- **Multi-Tenant Row-Level Security (RLS):** Tenant isolation is enforced inside PostgreSQL (`supabase/migrations/202612150001_init_compliance_schema.sql`) via JWT `org_id` claims.
- **Hardened Edge Delivery:** `vercel.json` enforces strict Content-Security-Policy (CSP), HSTS, `X-Frame-Options: DENY`, and `Permissions-Policy` headers, while `/api/ingest/telemetry` verifies constant-time HMAC-SHA256 signatures.

## Quick Start

```bash
# 1. Install dependencies
npm install

# 2. Run unit & cryptographic integrity tests
npm test

# 3. Start local development server (runs in Local Verification Mode without keys)
npm run dev
```

## Connecting Live Supabase & Vercel

1. Create a new Supabase project and execute `supabase/migrations/202612150001_init_compliance_schema.sql` in the SQL Editor.
2. Copy `.env.example` to `.env.local` and populate `VITE_SUPABASE_URL`, `VITE_SUPABASE_ANON_KEY`, `SUPABASE_SERVICE_ROLE_KEY`, and `INGEST_HMAC_SECRET`.
3. Push this repository to GitHub and import it into Vercel with the same environment variables configured.

## Architectural Decision Records

- [ADR-001: React + Vite SPA on Vercel Edge](docs/adr/ADR-001-react-vercel-edge.md)
- [ADR-002: Supabase PostgreSQL + JSONB](docs/adr/ADR-002-supabase-postgresql-jsonb.md)
- [ADR-003: Database-Enforced RLS](docs/adr/ADR-003-database-enforced-rls.md)
- [ADR-004: Hash-Chained Append-Only Logs](docs/adr/ADR-004-hash-chained-append-only-logs.md)
- [ADR-005: Realtime CDC + Webhook Fan-Out](docs/adr/ADR-005-realtime-cdc-webhook-fanout.md)
