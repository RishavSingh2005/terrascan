# TERRASCAN 9.0.3 — Security assessment record

## Assessment scope

Reviewed the 9.0.2 source archive, API route guards, OIDC tenant selection, database session lifecycle, RLS migration, audit chain, container configuration, and CI pipeline. This is an internal source/configuration assessment, not an independent penetration test.

## Additional issues found and corrected

### 1. Dashboard container bind address — corrected

The development dashboard was bound to `127.0.0.1` inside its container while Docker published the port on host loopback. Container loopback is not the host loopback, so the dashboard could be unreachable from the host. Streamlit now binds to `0.0.0.0` inside the container; Docker continues to publish `127.0.0.1:8501:8501`, limiting host access to the local machine by default.

### 2. Dashboard Compose API URL — corrected (follow-up local verification)

In `docker-compose.yml`, the `dashboard` service previously set `TERRASCAN_API_URL: http://127.0.0.1:8000`, which inside the container resolves to the `dashboard` container itself rather than the `api` service. Updated to `http://api:8000` and locked in with `test_docker_compose_dashboard_networking_policy`.

### 3. OIDC JWKS per-key LRU caching — corrected (follow-up local verification)

`src/terrascan/security.py` previously initialised `jwt.PyJWKClient(OIDC_JWKS_URL, cache_keys=True)`. In PyJWT 2.15.1, `cache_keys=True` enables an unbounded-TTL per-key LRU cache, meaning a revoked signing key removed from JWKS would remain trusted until evicted or process restart. Changed to `cache_keys=False, cache_jwk_set=True, lifespan=300, cooldown_duration=30` so the JWK Set stays cached with a 5-minute TTL, unknown-`kid` refreshes remain cooldown-throttled against DoS, and removed keys stop being trusted after refresh.

### 4. Tenant-isolation defence-in-depth & Unicode digit header handling — corrected (follow-up local verification)

- Added `enforce_selected_tenant()` checks to `POST /observations`, `GET /assets/{asset_id}/timeline`, and `POST /assets/{asset_id}/software` so cross-tenant object-ID access fails closed with HTTP `403` even when database-level RLS is unavailable (such as SQLite tests).
- Restricted `isdigit()` tenant-ID checks in `src/terrascan/security.py`, `src/terrascan/db.py`, and `src/terrascan/api.py` with `isascii()` so non-ASCII Unicode digits (e.g., Latin-1 superscript `²`) return HTTP `400`/`401` instead of raising an unhandled `ValueError` (`500`).

## Security automation added

- Bandit high-severity static analysis (`bandit -r src -ll -q`) in CI.
- Python dependency vulnerability audit (`pip-audit`) in CI.
- Existing unit/integration suite and compile check remain in CI.
- Added offline RS256 OIDC, JWKS key-rotation/revocation, claim-validation, HS256-confusion, membership-revocation, role-downgrade, cross-tenant IDOR/BOLA, and Compose-networking tests (`tests/test_oidc_and_tenant_isolation.py`).

These local runs do not replace a successful GitHub Actions workflow run on the target commit. Dependency advisories can change over time.

## Existing controls re-reviewed

- Production requests require a verified RS256 OIDC bearer token and a tenant selection present in the signed `org_ids` claim.
- Active database membership is checked after tenant context is established.
- Runtime membership writes are revoked; provisioning is separated from runtime credentials.
- Tenant RLS is enabled and forced for the listed tenant tables in the PostgreSQL migration.
- Relationship and evidence policies include linked-asset tenant checks.
- API audit records store request metadata rather than request bodies or bearer tokens.

## Known limitations and unclosed gates

1. **Live PostgreSQL RLS integration is unverified.** The test remains skipped without `TERRASCAN_TEST_POSTGRES_APP_URL`. Run it against PostgreSQL 16 (the Compose image) using the actual non-superuser, non-BYPASSRLS runtime role.
2. **No independent penetration test.** Route-level authorisation, IDOR/BOLA, token lifecycle, proxy trust, CORS/host configuration, request limits, DoS, and concurrency need independent testing.
3. **Dependency vulnerability finding from `pip-audit`.** Local `pip-audit --desc` exited `1` with **1 known vulnerability** in transitive dependency `pillow==13.0.0` (`CVE-2026-137940`, CWE-190 `ImageMath` `DIV_I`/`MOD_I` integer-overflow crash, no fix version published yet). `src/` does not import `PIL`/`pillow`/`ImageMath` (it is pulled in by `streamlit`), and `terrascan (9.0.3)` itself was skipped as a local editable package not on PyPI. Track and upgrade `pillow` once a fixed version is released.
4. **Audit chain is not immutable against a privileged database owner/operator.** Add an independently controlled immutable export/anchor. Also note `X-Request-ID` response header currently generates a separate UUID from `AuditEvent.request_id` (correlation gap to clean up in a future change).
5. **Rate limiting is process-local.** Use a shared limiter or gateway/WAF for multi-instance deployment; test client-IP trust behind reverse proxies.
6. **Operations readiness is incomplete.** Monitoring, alerting, backup/restore drills, incident response, disaster recovery, on-call, support, SLA, and capacity/load tests remain.
7. **Commercial readiness is incomplete.** Customer onboarding, billing, contracts/DPA, privacy and DPDP Act review, data licensing, and security policy need qualified review.
8. **Product assurance is incomplete.** Risk scoring remains heuristic; no calibrated ML probability or validated prediction claim. CPE version-range/logical configuration semantics remain partial.
9. **Real external OIDC provider integration is not exercised end-to-end.** Offline RS256 + local HTTP JWKS tests now pass (including key rotation/revocation after cooldown), but issuer discovery, clock skew, real IdP role mapping, deprovisioning, and token revocation behaviour still need testing against the chosen identity provider. Note also that PyJWT's 30s `cooldown_duration` delays picking up a newly rotated `kid` for up to 30 seconds after the previous successful JWKS fetch.

## Validation status (Windows 11, Python 3.11.15 `.venv`, local verification 2026-12-30)

- `python -m compileall -q src tests scripts migrations`: **passed** (exit code `0`).
- `pytest -q`: **64 passed, 1 skipped, 1 warning** in 47.47s (exit code `0`). The skipped test is `tests/test_postgres_rls_integration.py` because no live PostgreSQL URL/server is configured. The warning is a non-blocking `StarletteDeprecationWarning` from `fastapi/testclient.py` (`httpx` vs `httpx2`).
- `bandit -r src -ll -q`: **passed** (exit code `0`, 0 medium/high findings).
- `bandit -r src -q`: **passed** (exit code `0`, 0 findings across all severities).
- `pip-audit --desc`: **exit code `1`** — 1 known vulnerability in transitive dependency `pillow==13.0.0` (`CVE-2026-137940`, no fix version yet); `terrascan (9.0.3)` skipped (local package not on PyPI).
- Fresh SQLite migration (`alembic upgrade head` on a disposable temp DB): **passed** (`0001_initial` → `0005_rls_hardening (head)`, exit code `0`).
- API import + smoke check (`/health` → `200`, unauthenticated `/assets` → `401`): **passed** (exit code `0`).
- Docker Compose dashboard bind/networking assertions (`0.0.0.0` inside container, `127.0.0.1:8501:8501` on host, `TERRASCAN_API_URL: http://api:8000`): **passed** via `pytest`.
- `docker` and `psql` are not installed on `PATH` in this environment, so no Docker container runtime or live PostgreSQL 16 RLS test was executed.
- GitHub Actions CI run: **not yet verified**.

Passing SQLite/unit/offline-OIDC tests does not prove PostgreSQL RLS correctness or external IdP interoperability.

## Release decision

**Not approved for production customer data, public exposure, or commercial launch.** This assessment only improves development and CI guardrails. Do not claim certification or complete security assurance.
