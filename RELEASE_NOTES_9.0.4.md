# TERRASCAN 9.0.4 — TerraGraph, TerraChronicle & Security Hardening

> **Release status:** research / pilot development build. **Not** independently penetration-tested, certified, or approved for production customer data or commercial launch.

## What changed (real implementation, not a hollow version bump)

### 1. Security & operational cleanups
- **Audit correlation (`src/terrascan/security.py`):** unified `request_id` so the `X-Request-ID` HTTP response header matches `AuditEvent.request_id` in the database (including rate-limited `429` responses).
- **Audit chain verification (`src/terrascan/security.py`):** `verify_audit_chain()` now tracks the exact count of verified rows instead of `row.id - 1`, staying accurate across ID gaps or non-1 starting IDs.
- **Process-local rate limiter hardening (`src/terrascan/security.py`):** `SlidingWindowLimiter` now prunes expired buckets and enforces `max_keys=10000` (reserving a slot before inserting a new key) to prevent unbounded memory growth under rotating client IPs. Multi-instance production deployments still require Redis or a gateway/WAF limiter.
- **Inherited 9.0.3 local assessment fixes verified in this build:**
  - `docker-compose.yml` dashboard `TERRASCAN_API_URL` corrected to `http://api:8000`.
  - `PyJWKClient` switched from unbounded per-key LRU cache (`cache_keys=True`) to TTL-bounded JWK Set cache (`cache_keys=False, cache_jwk_set=True, lifespan=300, cooldown_duration=30`).
  - `enforce_selected_tenant()` added to `POST /observations`, `GET /assets/{asset_id}/timeline`, and `POST /assets/{asset_id}/software`.
  - `isascii()` added to `isdigit()` checks for `org_ids` and `X-Organisation-ID`.

### 2. Module 1 — TerraGraph (`src/terrascan/terragraph.py`)
- Classifies every relationship as `observed_fact`, `inferred_relationship`, or `unverified_possibility`.
- Explicitly flags certificate-related relationships with `ownership_implied: false` and warns that certificate association never proves ownership.
- Computes NetworkX layout coordinates, structural centrality, provenance completeness, and time-valid exposure paths.
- New API endpoints:
  - `POST /relationships/{relationship_id}/close` (record `valid_until`, tenant-isolated)
  - `GET /graph/{organisation_id}/terragraph` (full temporal snapshot)
  - `GET /graph/{organisation_id}/query` (bounded multi-hop query with evidence paths & direction/type filters)
  - `GET /graph/{organisation_id}/diff` (added/removed/changed/persisting relationships between two timestamps)
- Dashboard tab **TerraGraph** renders an interactive Plotly + NetworkX graph color-coded by assertion class alongside provenance and centrality tables.

### 3. Module 2 — TerraChronicle (`src/terrascan/terrachronicle.py`)
- Builds a unified chronological exposure timeline from registered assets, observations, relationship openings/closings, software observations, and evidence records.
- Tracks `new_assets`, `stale_assets`, `never_observed_assets`, and `change_event_count`.
- Explicitly computes **static snapshot vs temporal history** (Research Experiment A groundwork): detects **transient relationships** that opened and closed inside the window and would be invisible to a single point-in-time snapshot.
- New API endpoint: `GET /organisations/{organisation_id}/chronicle`.
- New dashboard tab **TerraChronicle** with event-category chart, blind-spot callouts, and chronological evidence table.

### 4. Vulnerability matching & TerraExplain risk scoring
- **`src/terrascan/vulnerability_matching.py` + Alembic migration `0006_cpe_version_ranges`:** adds optional NVD-style numeric dotted version-range bounds (`version_start_including`, `version_start_excluding`, `version_end_including`, `version_end_excluding`) with simple prerelease ordering (`dev`/`alpha`/`beta`/`rc`). Contradictory bounds and vendor-specific suffixes fail safely to `unknown`.
- **`src/terrascan/scoring.py`:** remains a transparent heuristic (`not a calibrated probability or validated ML model`) and now adds `known_facts`, `uncertainties`, and `recommended_verification`.
- New API endpoint `GET /organisations/{organisation_id}/prioritisation` (Experiment B groundwork): compares neutral KEV/EPSS heuristic baseline against TerraGraph relationship-aware heuristic prioritisation per `(asset, cve)` match.

## Verified results (Windows 11, Python 3.11.15 `.venv`, 2026-12-30)

- `python -m compileall -q src tests scripts migrations`: **passed** (exit code `0`).
- `pytest -q` (against disposable temp SQLite DB): **72 passed, 1 skipped, 1 warning** in 44.57s (exit code `0`). Skipped test: `tests/test_postgres_rls_integration.py` (no live PostgreSQL URL).
- `alembic upgrade head` → `downgrade 0005_rls_hardening` → `upgrade head` (temp SQLite DB): **passed** (`0006_cpe_version_ranges (head)`).
- `bandit -r src -ll -q` and `bandit -r src -q`: **passed** (exit code `0`, 0 findings).
- `pip-audit --desc` (last run; no dependencies changed): **exit code `1`** — 1 known vulnerability in transitive dependency `pillow==13.0.0` (`CVE-2026-137940`, no fix version yet; pulled in by `streamlit`, unused in `src/`).

## Still NOT verified / blocked / pending

1. **Live PostgreSQL 16 RLS integration test** — `docker` and `psql` are not installed on this machine.
2. **Docker Compose runtime validation** — `docker` is not installed.
3. **Real external OIDC identity provider test** (offline RS256 + local HTTP JWKS tests passed; external Auth0/Keycloak/Entra ID test pending).
4. **Independent penetration testing, SAST/DAST beyond Bandit, and load/DoS testing.**
5. **Distributed rate limiting (Redis/WAF)** and **external immutable audit log anchoring.**
6. **Operations readiness** (monitoring, alerting, backups/restore, DR, incident response, on-call, SLAs).
7. **Research validation** (Experiments A/B/C on real labelled, provenance-backed datasets — no superiority claim until executed).
8. **Commercial/legal readiness** (billing, onboarding, DPA, DPDP Act/privacy review, data licensing, customer contracts).
9. **Local dev SQLite note:** if you have an older `terrascan.db` created before migration `0006_cpe_version_ranges`, remove it and run `alembic upgrade head` on a fresh SQLite file so all columns exist.
