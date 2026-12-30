# TERRASCAN 6.0 — Verified Vulnerability Intelligence

## New
- Software inventory records tied to explicitly authorised assets.
- CPE 2.3 parser and conservative exact/wildcard applicability matching.
- Sourced vulnerability CPE criteria with confidence and provenance.
- Organisation-level applicability report and dashboard view.
- Alembic migration `0002_cpe_intel`.
- Unit and API integration coverage for applicability workflows.

## Validation performed in this build environment
- `python -m compileall -q src tests migrations`
- `pytest -q` — 23 passed.
- Fresh SQLite Alembic migration from base to `0002_cpe_intel`.
- ZIP integrity check.

## Known limitations
- No full NVD CPE match-spec implementation (version ranges and logical configurations remain future work).
- Applicability is triage, not proof of exploitability.
- Shared API-key gate is not user identity or tenant isolation.
- No independent penetration test or real customer benchmark has been completed.
