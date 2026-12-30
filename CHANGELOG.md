## 9.0.4 — TerraGraph, TerraChronicle & security hardening

- Added `src/terrascan/terragraph.py` with epistemic relationship classification (`observed_fact`, `inferred_relationship`, `unverified_possibility`), certificate non-ownership guard, NetworkX layout/centrality, temporal exposure, multi-hop evidence-path query, and snapshot diff.
- Added `src/terrascan/terrachronicle.py` with chronological infrastructure timeline, asset lifecycle (`new`, `stale`, `never_observed`), and static-snapshot vs temporal transient-relationship detection.
- Added API endpoints `POST /relationships/{id}/close`, `GET /graph/{org}/terragraph`, `GET /graph/{org}/query`, `GET /graph/{org}/diff`, `GET /organisations/{org}/chronicle`, and `GET /organisations/{org}/prioritisation`.
- Upgraded Streamlit dashboard with interactive Plotly + NetworkX **TerraGraph** tab, new **TerraChronicle** tab, and prioritisation comparison table.
- Added conservative NVD-style numeric dotted version-range matching in `src/terrascan/vulnerability_matching.py` plus Alembic migration `0006_cpe_version_ranges`.
- Added TerraExplain fields (`known_facts`, `uncertainties`, `recommended_verification`) to `src/terrascan/scoring.py` while keeping scoring explicitly heuristic.
- Unified `X-Request-ID` response header with `AuditEvent.request_id`, fixed `verify_audit_chain()` verified-count reporting across ID gaps, and bounded `SlidingWindowLimiter` memory with pruning and `max_keys`.
- Verified locally on Windows 11 / Python 3.11.15: `compileall` passed, `pytest` 72 passed / 1 skipped (temp SQLite DB), Alembic `0001`–`0006` upgrade/downgrade/upgrade passed, `bandit` 0 findings; `pip-audit` still reports transitive `pillow==13.0.0` (`CVE-2026-137940`, no fix version yet). Live PostgreSQL 16 RLS, Docker runtime, real external IdP, and independent pen-test remain pending.

## 9.0.3 — Deployment and assessment hardening

- Fixed the dashboard container bind address while keeping the published host port loopback-only.
- Updated `docker-compose.yml` dashboard `TERRASCAN_API_URL` from `http://127.0.0.1:8000` to `http://api:8000`.
- Changed `PyJWKClient` in `src/terrascan/security.py` from unbounded per-key LRU caching (`cache_keys=True`) to TTL-bounded JWK Set caching (`cache_keys=False`, `cache_jwk_set=True`, `lifespan=300`, `cooldown_duration=30`) so revoked signing keys stop being trusted after refresh.
- Added `enforce_selected_tenant()` defence-in-depth checks to `POST /observations`, `GET /assets/{asset_id}/timeline`, and `POST /assets/{asset_id}/software`, and hardened tenant-ID digit checks with `isascii()`.
- Added offline RS256 OIDC, JWKS key-rotation/revocation, tenant-isolation, and Compose-networking tests (`tests/test_oidc_and_tenant_isolation.py`).
- Updated dashboard/API version labels.
- Added Bandit high-severity and pip-audit dependency checks to CI.
- Updated the security assessment record with local verified results (`pytest`: 64 passed, 1 skipped; `bandit`: 0 findings; `pip-audit`: 1 transitive finding in `pillow==13.0.0` `CVE-2026-137940`, no fix version yet) and remaining release gates.

## 9.0.2 — PostgreSQL RLS and middleware hardening

- Removed unscoped middleware asset lookups that conflict with PostgreSQL FORCE ROW LEVEL SECURITY.
- Strengthened database policies so asset relationships and asset-linked evidence cannot cross tenant boundaries.
- Applied RLS to organisation membership rows and set verified tenant context before membership lookup.
- Added a regression test and an opt-in live PostgreSQL RLS integration test.
- Live PostgreSQL integration remains unverified in environments without a configured test database.

# Changelog

## 9.0.1 — Security review patch
- Prevent runtime schema auto-creation in production; migrations remain the only schema-change path.
- Added explicit request-tenant versus payload-tenant checks to asset, relationship, and evidence creation.
- Reject malformed/non-positive organisation identifiers before database conversion.
- Tightened validation of OIDC `org_ids` claims.
- Extended production preflight to verify RLS is enabled, forced, and has policies on all five protected tables.
- Corrected tenant-context lifecycle documentation and added regression tests.

## 9.0.0 — Tenant isolation foundation
- Added OIDC-subject organisation memberships, role-gated writes, tenant selection, PostgreSQL RLS migration, and operator provisioning workflow.

## 8.0.0 — Commercial readiness foundation
- Production OIDC JWT verification and fail-closed tenant route guards.
- Production configuration preflight and commercial readiness documentation.
