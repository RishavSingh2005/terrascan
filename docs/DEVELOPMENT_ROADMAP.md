# TERRASCAN Development Roadmap (Honest, Evidence-Gated)

Current baseline: **TERRASCAN 9.0.4** (research/pilot development build — **not** production-approved).

## Immediate Unblocked Engineering Track (No Docker/Admin Required)

1. **Dashboard `401` UX & API Security Hardening (in progress now)**
   - Health-first dashboard probe + clean `401` guidance banner (`src/terrascan/dashboard.py`).
   - Request-body size limit middleware (`413 Payload Too Large`), deny-by-default configurable CORS, trusted-proxy handling note.
   - Clean up auto-fixable Ruff findings without altering runtime semantics.
2. **Phase 4 — Distributed Rate Limiter Interface & Audit Checkpoint Export**
   - Pluggable `RateLimiter` (`SlidingWindowLimiter` + atomic Lua `RedisSlidingWindowLimiter` activated via `TERRASCAN_REDIS_URL`).
   - Signed/hashed external audit checkpoint exporter (`GET /audit/checkpoint`, optional HMAC-SHA256 via `TERRASCAN_AUDIT_SIGNING_KEY`).
   - Concurrent audit-write & failure-recovery tests.
3. **Phase 7 — TerraSignal Ingestion Reliability**
   - Retry/backoff, schema validation, source provenance manifests (URL, timestamp, SHA-256, licence), freshness reporting, CISA KEV + FIRST EPSS + NVD/OSV enrichment.
4. **Phase 8 — Vulnerability Matching Hardening**
   - Escaped CPE 2.3 parsing, NVD AND/OR logical configuration trees, negated configs, explicit 5-state applicability vocabulary.
5. **Phase 5 & 6 — Advanced TerraGraph & TerraChronicle**
   - Asset normalisation, duplicate detection, remediation impact analysis, change-event classification, late-arriving event handling, temporal anomaly detection.
6. **Phase 9 & 14 — TerraPredict Real Data & Research Experiments A/B/C**
   - Collect real timestamped CISA KEV + FIRST EPSS + NVD data (leakage-free snapshots).
   - Run chronological split benchmarks (LR, RF, XGBoost/LightGBM vs CVSS/EPSS/heuristic) with calibration & uncertainty reporting.
   - Save reproducible outputs under `artifacts/research/`.
7. **Phase 12 — Production Next.js + TypeScript Frontend**
   - Node.js `v24.18.0` is available locally; scaffold clean enterprise UI consuming live FastAPI endpoints with dark/light theme and Cytoscape.js/Plotly.

## System-Installation-Gated Track (Requires User Approval / Install)

- **Phase 1 — Live PostgreSQL 16 RLS Verification:** Install Docker Desktop (or PostgreSQL 16 + WSL2 distro), run `alembic upgrade head`, `python scripts/preflight.py`, and expand/run `tests/test_postgres_rls_integration.py`.
- **Phase 2 — Live Keycloak OIDC Integration:** Run Keycloak in Docker for full OAuth2/OIDC, refresh-token, MFA, key-rotation, and revocation verification.
- **Phase 4 (live) — Live Redis Rate Limiter Verification:** Test `RedisSlidingWindowLimiter` across multiple uvicorn workers against a live Redis container.
- **Phase 17 — Docker Compose Runtime & Container Scan (Trivy):** Build/start full stack and run end-to-end tests + image vulnerability scan.

## External / Human-Gated Track

- Independent penetration testing & DAST (authorised scope only).
- Qualified legal review (DPA, Privacy Policy, India DPDP Act, data licensing, SLAs).
- Authorised customer commercial pilot & billing integration (sandbox first).
- Explicit owner approval before public launch.
