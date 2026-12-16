# ADR-001: React + Vite SPA Deployed on Vercel Edge

## Status
Accepted

## Context
The compliance monitoring dashboard requires deterministic static asset hashing, strict HTTP security headers (CSP, HSTS, X-Frame-Options), and serverless ingestion endpoints without managing persistent virtual machine infrastructure.

## Decision
Use React 18 + Vite + TypeScript for the frontend dashboard and Vercel Edge Functions (`/api/ingest/telemetry`) for authenticated HMAC-SHA256 telemetry ingestion.

## Consequences
- **Positive:** Zero-ops immutable deployments, sub-second global edge validation, and strict CSP isolation.
- **Trade-off:** Long-running compliance scans must push results asynchronously via webhook rather than blocking an Edge request.
