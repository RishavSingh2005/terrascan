# TERRASCAN 9.0.4 — Component Implementation Status Matrix

Last audited: **2026-12-30** (Windows 11, Python 3.11.15 `.venv`, AMD Ryzen 7, 16 GB RAM, RTX 3050 4 GB VRAM).

Allowed status labels: **Implemented** | **Tested** | **Verified** | **Partial** | **Pending** | **Blocked** | **Requires independent assessment**.

## Environment & Tooling Inventory (Verified)

| Item | Actual Status | Notes |
|---|---|---|
| Python 3.11 `.venv` | **Verified** | `CPython 3.11.15`, 93 packages installed |
| Git repository | **Pending** | `.git` not initialized in `terrascan_assessment/` |
| Node.js / npm | **Verified** | `node v24.18.0`, `npm 11.16.0` (ready for Next.js frontend) |
| NVIDIA GPU | **Verified** | `NVIDIA GeForce RTX 3050 Laptop GPU`, `4096 MiB`, driver `592.00` |
| Docker Desktop | **Blocked** | `docker` not installed on `PATH` (needs user/admin install) |
| WSL2 distro | **Blocked** | `wsl.exe` present (default v2), **0 distributions installed** |
| PostgreSQL 16 (`psql`) | **Blocked** | Not installed locally |
| Redis (`redis-server`) | **Blocked** | Not installed locally |
| `syft` / `trivy` | **Pending** | Not installed; CycloneDX SBOM generated via `pip-audit` instead |

## Component-by-Component Matrix

| Component | Path | Status | Evidence / Remaining Gap |
|---|---|---|---|
| FastAPI core API (`v9.0.4`) | `src/terrascan/api.py` | **Verified** (local SQLite) | Endpoints live, health check `200`, auth enforced (`401`/`403`) |
| Dashboard (Streamlit dev UI) | `src/terrascan/dashboard.py` | **Implemented / Tested** | Fixed `401` UX (health check + single auth banner + sidebar guidance); interactive TerraGraph & TerraChronicle tabs |
| Local `.env` API key | `.env` | **Verified** | Replaced all 3 placeholders with 48-char cryptographic secrets; live API tested (`401` without key, `200` with key) |
| SQLite schema & Alembic (`0001`–`0006`) | `migrations/` | **Verified** | Upgrade → downgrade `0005` → re-upgrade `0006_cpe_version_ranges` passed on fresh temp DB |
| PostgreSQL 16 + FORCE RLS | `migrations/versions/0004*`, `0005*`, `tests/test_postgres_rls_integration.py` | **Implemented / Blocked** | Code & migrations written; live PostgreSQL test **skipped** because Docker/PostgreSQL not installed |
| OIDC JWT verification (RS256) | `src/terrascan/security.py`, `tests/test_oidc_and_tenant_isolation.py` | **Tested** (offline JWKS) | TTL-bounded JWKS cache, rotation/revocation, HS256 confusion, bad claims tested locally; **real external IdP (e.g. Keycloak) Pending** |
| RBAC & tenant membership | `src/terrascan/db.py`, `scripts/provision-membership.py` | **Tested** (SQLite) | Missing/revoked membership, viewer read-only, cross-tenant IDOR tests pass; live PostgreSQL verification **Blocked** |
| Request-size limit & CORS policy | `src/terrascan/security.py`, `src/terrascan/api.py` | **Tested** | `MAX_REQUEST_BYTES` (`413`), invalid `Content-Length` (`400`), deny-by-default `TERRASCAN_CORS_ORIGINS` |
| Rate limiting | `src/terrascan/rate_limit.py`, `src/terrascan/security.py` | **Partial** | Bounded process-local limiter + atomic Lua `RedisSlidingWindowLimiter` (tested with fake Redis); live Redis test **Blocked** |
| Audit log hash chain & correlation | `src/terrascan/security.py`, `src/terrascan/audit_checkpoint.py` | **Tested / Partial** | Unified `X-Request-ID`, gap-safe `verify_audit_chain()`, `GET /audit/checkpoint` with optional HMAC-SHA256; external append-only sink **Pending** |
| **TerraGraph** | `src/terrascan/terragraph.py` | **Tested** | Epistemic classes, certificate non-ownership guard, NetworkX layout/centrality, query, diff; cloud/vuln entity enrichment & remediation impact **Pending** |
| **TerraChronicle** | `src/terrascan/terrachronicle.py` | **Tested** | Timeline, new/stale/never-observed assets, transient-relationship detection vs static snapshot; anomaly detection & late-event dedup **Pending** |
| **TerraSignal** | `src/terrascan/ingestion/feeds.py` | **Partial** | CISA KEV + FIRST EPSS fetch works; retry/backoff, checksums, manifest, NVD/OSV/MITRE ATT&CK/CWE, freshness reports **Pending** |
| Vulnerability matching (CPE 2.3) | `src/terrascan/vulnerability_matching.py`, `0006_cpe_version_ranges` | **Tested / Partial** | Exact, wildcard, and conservative numeric dotted version ranges tested; NVD AND/OR trees, negated configs, escaped CPE, OSV **Pending** |
| **TerraPredict** | `src/terrascan/scoring.py`, `src/terrascan/benchmark.py` | **Partial** | Transparent heuristic v0.4 + baseline LogisticRegression scaffold; **no real historical dataset trained or validated yet** |
| **TerraExplain** | `src/terrascan/scoring.py` | **Partial** | Returns `known_facts`, `uncertainties`, `recommended_verification`, factor breakdown; SHAP & contradictory evidence handling **Pending** |
| Static security (`bandit`) | `artifacts/verification/bandit.json` | **Verified** | Exit code `0`, **0 findings** across all severities |
| Lint (`ruff`) | `artifacts/verification/ruff.json` | **Partial** | **86 findings** (34 auto-fixable, mostly `I001`, `B008` FastAPI defaults, `BLE001`) |
| Dependency audit (`pip-audit`) & SBOM | `artifacts/verification/pip-audit.json`, `sbom-cyclonedx.json` | **Verified (1 finding)** | `pillow==13.0.0` `CVE-2026-137940` (transitive via `streamlit==1.69.0`, unused in `src/`); PyPI latest currently `13.0.0` (advisory states fixed in `13.1.0`) |
| Production frontend (Next.js/TS) | — | **Pending** | Node `v24.18.0` / npm `11.16.0` available locally |
| Supporting modules (`TerraDiscover`, `TerraWatch`, `TerraRemediate`, `TerraAgent`, `TerraCloud`, `TerraSupply`, `TerraSim`, `TerraReport`, `TerraConnect`, `TerraGuard`) | — | **Pending** | Planned after core 5 engines & DB/security foundations |
| Research Experiments A/B/C | `artifacts/research/` | **Pending** | Code foundations exist for A (`chronicle`) & B (`prioritisation`); real datasets & runs pending |
| Ops (OTel, Prometheus, backups, DR, load tests) | — | **Pending** | Not yet implemented/drilled |
| Independent penetration test | — | **Requires independent assessment** | Never substitute automated checks for human pen-test |
| Commercial / legal / DPDP Act review | `docs/COMMERCIAL_READINESS.md` | **Pending / Requires legal review** | Draft readiness checklist only |
