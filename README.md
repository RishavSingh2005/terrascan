# TERRASCAN 9.0.4

**Adaptive Cyber Exposure Intelligence** — a defensive research and pilot platform for authorised asset inventory, vulnerability context, temporal observations, relationship analysis, and evidence-backed prioritisation.

> **Product status:** research/pilot foundation. Not independently penetration-tested, certified, or approved for unrestricted commercial launch. Do not use it to assess assets without ownership or explicit written authorisation.

## Capabilities

- FastAPI service and Streamlit analyst dashboard with interactive **TerraGraph** visualisation and **TerraChronicle** timeline.
- SQLite for local development; PostgreSQL for production tenant isolation.
- CISA KEV and FIRST EPSS ingestion.
- Explicitly authorised asset inventory, observations, and temporal relationships (including closing relationships via `POST /relationships/{id}/close`).
- Evidence provenance records with SHA-256 content fingerprints.
- **TerraGraph** (`terragraph.py`): epistemic relationship classification (`observed_fact`, `inferred_relationship`, `unverified_possibility`), certificate non-ownership guard, multi-hop query, snapshot diff, centrality, and time-aware exposure analysis.
- **TerraChronicle** (`terrachronicle.py`): historical change timeline, stale/new/unobserved asset tracking, and transient-relationship detection vs static snapshots.
- CPE 2.3 software inventory and sourced affected-CPE criteria with conservative numeric dotted version-range matching (`0006_cpe_version_ranges`). Vendor-specific version suffixes and logical AND/OR CPE configuration trees remain marked `unknown`.
- Transparent heuristic risk scoring with TerraExplain fields (`known_facts`, `uncertainties`, `recommended_verification`); no calibrated production ML risk model is included.
- OIDC JWT verification (TTL-bounded JWKS caching), organisation membership checks, role-gated writes, defence-in-depth tenant checks, and PostgreSQL RLS foundation.
- Metadata-only hash-linked request audit trail with `X-Request-ID` correlation.

## Windows 11 local development

1. Install Python 3.10+.
2. Open PowerShell in the project directory:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -e ".[dev,research]"
Copy-Item .env.example .env
```

3. Keep `TERRASCAN_ENV=development` and the SQLite URL in `.env`.
4. Run migrations and start the API:

```powershell
$env:PYTHONPATH = "$PWD\src"
alembic upgrade head
uvicorn terrascan.api:app --reload
```

5. In another terminal, activate the environment and run:

```powershell
$env:PYTHONPATH = "$PWD\src"
streamlit run src/terrascan/dashboard.py
```

6. API docs: `http://127.0.0.1:8000/docs`. Run tests with `pytest -q`.

## Production / controlled pilot architecture

Production requires PostgreSQL, HTTPS OIDC issuer/JWKS, a separate non-superuser runtime database role, and an identity-provider-issued `org_ids` claim. Tenant requests require `X-Organisation-ID`, a matching signed claim, and an active database membership for the exact OIDC `sub`. `viewer` is read-only; `analyst`, `admin`, and `owner` may write tenant data. Platform-wide provisioning and global administration require `platform_admin`.

The Docker Compose stack applies Alembic migrations using a migration administrator and runs the API using the separate `terrascan_app` role. Configure `POSTGRES_PASSWORD`, `TERRASCAN_APP_DB_PASSWORD`, `TERRASCAN_OIDC_ISSUER`, `TERRASCAN_OIDC_AUDIENCE`, and `TERRASCAN_OIDC_JWKS_URL` securely. The API binds to localhost; put it behind a properly configured TLS gateway for any remote deployment. The dashboard is development-profile only.

Provision a user membership using the controlled operator script and a privileged operator database URL:

```powershell
python scripts/provision-membership.py --help
```

Read `docs/TENANT_ISOLATION_9.0.md`, `docs/SECURITY_MODEL.md`, and `docs/COMMERCIAL_READINESS.md` before a pilot. `python scripts/preflight.py` checks production configuration, runtime database role, migration presence, and RLS policy state. It is not a penetration test.

## Important limitations / launch gates

- Live PostgreSQL RLS, connection-pool reuse, and cross-tenant endpoint isolation must be integration-tested against the exact deployment stack.
- Independent penetration testing, SAST/DAST, security monitoring, backup/restore drills, disaster recovery, and incident response procedures are outstanding.
- Customer self-service onboarding/invitations, billing, support processes, contractual SLAs, and legal/privacy review are not implemented.
- Rate limiting is process-local; use a gateway/WAF or shared distributed limiter for multi-instance deployment.
- The audit hash chain is not immutable against a privileged database operator.
- Risk scoring is heuristic, and CPE matching is partial. No universal attack prediction or calibrated probability claim is made.
- Review data licensing and applicable privacy/data-protection requirements before handling customer data.

## Research direction

Evaluate temporal exposure detection against static snapshot diffs, relationship-aware prioritisation against CVSS/EPSS baselines, and evidence/explanation quality using labelled, provenance-backed data. Use temporal and organisation-held-out evaluation, leakage checks, uncertainty reporting, and reproducible baselines.

## Project layout

```text
src/terrascan/       API, data models, scoring, graph and temporal engines
migrations/          Alembic schema migrations
tests/               automated regression tests
docs/                architecture, security and research plans
scripts/             preflight, provisioning and benchmark tools
db/init/             PostgreSQL role bootstrap
```

## Licence and data

See `LICENSE`. Check source dataset terms before storing or redistributing collected data.
