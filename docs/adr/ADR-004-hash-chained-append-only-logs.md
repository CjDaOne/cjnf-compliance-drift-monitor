# ADR-004: SHA-256 Hash-Chained Append-Only Evidence Store

## Status
Accepted

## Context
PCI DSS 4.0.1 Requirement 10.3.4 and NIST SP 800-171 Control 3.3.8 mandate that audit logs be protected from unauthorized modification or deletion.

## Decision
1. Enforce a PostgreSQL `BEFORE UPDATE OR DELETE` trigger (`prevent_audit_log_mutation`) on `telemetry_events`.
2. Link every new record to its predecessor via `prev_hash` and `record_hash` computed over canonicalized JSON fields.

## Consequences
- **Positive:** Any out-of-band database modification immediately breaks chain verification in the dashboard and exported audit bundles.
- **Trade-off:** Erroneous telemetry entries must be superseded by a new compensating event rather than updated in place.
