# ADR-002: Supabase PostgreSQL + JSONB for Telemetry Evidence

## Status
Accepted

## Context
Compliance telemetry spans heterogeneous infrastructure collectors (Linux CIS agents, cloud configuration snapshots, network firewalls) while requiring ACID guarantees and relational tenant boundaries.

## Decision
Store telemetry events in Supabase PostgreSQL using strongly typed metadata columns (`org_id`, `control_id`, `framework`, `record_hash`) paired with a GIN-indexed `JSONB` payload column.

## Consequences
- **Positive:** Relational integrity combined with flexible schema-validated telemetry payloads.
- **Trade-off:** High-volume production deployments should implement monthly declarative partitioning on `created_at`.
