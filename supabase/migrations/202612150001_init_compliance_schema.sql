-- ============================================================================
-- Migration: 202612150001_init_compliance_schema.sql
-- Purpose: Multi-tenant PCI DSS 4.0.1 & NIST SP 800-171 telemetry evidence store
-- Security Controls:
--   * Row-Level Security (RLS) isolating tenants via JWT `org_id` claim
--   * Append-only trigger blocking UPDATE/DELETE on audit logs (PCI Req 10.3.4)
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- 1. Organizations table
CREATE TABLE IF NOT EXISTS public.organizations (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name TEXT NOT NULL,
  compliance_scope TEXT[] NOT NULL DEFAULT ARRAY['PCI-DSS-4.0.1', 'NIST-800-171-R2'],
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

COMMENT ON TABLE public.organizations IS 'Tenant boundary for multi-tenant compliance monitoring.';

-- 2. Immutable Telemetry & Drift Evidence Table
CREATE TABLE IF NOT EXISTS public.telemetry_events (
  id UUID PRIMARY KEY,
  org_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE RESTRICT,
  source TEXT NOT NULL,
  asset_id TEXT NOT NULL,
  control_id TEXT NOT NULL,
  framework TEXT NOT NULL CHECK (framework IN ('PCI-DSS-4.0.1', 'NIST-800-171-R2')),
  status TEXT NOT NULL CHECK (status IN ('PASS', 'DRIFT_DETECTED', 'CRITICAL_DRIFT', 'UNKNOWN')),
  payload JSONB NOT NULL,
  prev_hash TEXT NOT NULL,
  record_hash TEXT NOT NULL UNIQUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_telemetry_org_created
  ON public.telemetry_events (org_id, created_at ASC);

CREATE INDEX IF NOT EXISTS idx_telemetry_payload_gin
  ON public.telemetry_events USING GIN (payload);

COMMENT ON TABLE public.telemetry_events IS 'Append-only, SHA-256 hash-chained compliance evidence log (PCI DSS Req 10.3.4).';
COMMENT ON COLUMN public.telemetry_events.record_hash IS 'SHA-256 digest linking prev_hash and canonical record fields.';

-- 3. Enforce Append-Only Immutability (Block UPDATE and DELETE)
CREATE OR REPLACE FUNCTION public.prevent_audit_log_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
  RAISE EXCEPTION 'PCI DSS 10.3.4 Violation: telemetry_events is append-only; % operations are prohibited.', TG_OP;
END;
$$;

DROP TRIGGER IF EXISTS trg_telemetry_immutable ON public.telemetry_events;
CREATE TRIGGER trg_telemetry_immutable
  BEFORE UPDATE OR DELETE ON public.telemetry_events
  FOR EACH ROW
  EXECUTE FUNCTION public.prevent_audit_log_mutation();

-- 4. Enable Row-Level Security (RLS)
ALTER TABLE public.organizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.telemetry_events ENABLE ROW LEVEL SECURITY;

-- Policy: Authenticated users can only read rows matching their JWT org_id claim
CREATE POLICY "tenant_read_own_telemetry"
  ON public.telemetry_events
  FOR SELECT
  TO authenticated
  USING (org_id = (auth.jwt() ->> 'org_id')::UUID);

CREATE POLICY "tenant_read_own_org"
  ON public.organizations
  FOR SELECT
  TO authenticated
  USING (id = (auth.jwt() ->> 'org_id')::UUID);
