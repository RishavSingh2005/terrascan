# TERRASCAN Security Release Gates

Last updated: **2026-12-30** (`v9.0.4`).

| Gate ID | Requirement | Status | Evidence / Blocker |
|---|---|---|---|
| SG-01 | Python compilation clean | **Verified** | `compileall` exit `0` |
| SG-02 | Unit & offline security regression suite | **Verified** | `pytest`: **75 passed, 1 skipped** (temp SQLite DB) |
| SG-03 | Bandit static analysis (`src/`) | **Verified** | `artifacts/verification/bandit.json` — exit `0`, 0 findings (after fixing B110 in `dashboard.py`) |
| SG-04 | Dependency vulnerability audit (`pip-audit`) | **Open (1 finding)** | `pillow==13.0.0` `CVE-2026-137940` (moderate, `ImageMath` `DIV_I`/`MOD_I` SIGFPE). Advisory states fixed in `13.1.0`; PyPI currently serves max `13.0.0`. Dependency chain: `terrascan -> streamlit -> pillow`. Not imported in `src/`. Re-check when `pillow>=13.1.0` ships; consider moving `streamlit` to optional `[dashboard]` extra. |
| SG-05 | CycloneDX SBOM generated | **Verified** | `artifacts/verification/sbom-cyclonedx.json` |
| SG-06 | Ruff static lint clean | **Open** | 86 findings (34 auto-fixable) captured in `artifacts/verification/ruff.json` |
| SG-07 | Offline RS256 OIDC + JWKS rotation/revocation | **Tested** | `tests/test_oidc_and_tenant_isolation.py` |
| SG-08 | Live external OIDC IdP (e.g. Keycloak) | **Blocked / Pending** | Requires Docker / IdP deployment |
| SG-09 | Live PostgreSQL 16 FORCE RLS integration | **Blocked** | `docker` and `psql` not installed on this machine |
| SG-10 | Request size limits & deny-by-default CORS | **Tested** | `MAX_REQUEST_BYTES` (`413`) + invalid `Content-Length` (`400`) + explicit `TERRASCAN_CORS_ORIGINS` (empty default) in `security.py` & `api.py` |
| SG-11 | Distributed Redis-backed rate limiting | **Partial (live test blocked)** | `RedisSlidingWindowLimiter` (atomic Lua + configurable outage policy) implemented & unit-tested with fake Redis in `src/terrascan/rate_limit.py`; live multi-worker Redis test blocked until Redis/Docker installed |
| SG-12 | External signed audit checkpoint / immutable anchor | **Partial** | `GET /audit/checkpoint` exports verifiable checkpoint + optional HMAC-SHA256 (`TERRASCAN_AUDIT_SIGNING_KEY`); external append-only storage anchor & alerting still pending |
| SG-13 | Container build + Trivy image scan | **Blocked** | `docker` and `trivy` not installed |
| SG-14 | Local `.env` placeholder secret replaced | **Verified** | Generated strong 48-char random secrets for `TERRASCAN_API_KEY`, `POSTGRES_PASSWORD`, and `TERRASCAN_APP_DB_PASSWORD` in `.env` (not printed to chat); live API verified returning `200` with key and `401` without |
| SG-15 | Independent human penetration test & DAST | **Requires independent assessment** | Mandatory before production customer data |
| SG-16 | Legal/DPDP/DPA/data-licence review | **Pending** | Requires qualified legal counsel |

**Release decision:** **NOT APPROVED** for public exposure, regulated/customer production data, or paid commercial launch.
