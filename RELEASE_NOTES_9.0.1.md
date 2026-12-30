# TERRASCAN 9.0.1 — Security review patch

This patch hardens the 9.0 tenant-isolation foundation after a source review.

## Changes
- Production API startup no longer calls `Base.metadata.create_all`; deploy schema changes only through Alembic migrations.
- Asset, relationship, and evidence creation explicitly compare payload organisation IDs with the verified tenant-selection header. PostgreSQL RLS remains an independent database enforcement layer.
- OIDC `org_ids` values and `X-Organisation-ID` are validated as positive integer identifiers.
- Production preflight now checks that row-level security is enabled and forced, and that the expected policy exists, on assets, asset relationships, evidence, observations, and software components.
- Documentation now accurately describes the session-scoped PostgreSQL tenant context and its cleanup.

## Validation
- `pytest -q`: 29 passed.
- `python -m compileall -q src tests scripts migrations`: passed.
- Clean SQLite Alembic migration from base through revision 0004: passed.
- ZIP integrity: passed.
- Ruff was not available in the validation environment.
- Live PostgreSQL RLS integration and pool-reuse tests were not run; they remain a required deployment gate.

This patch does not constitute penetration testing, a security certification, or commercial launch approval.
