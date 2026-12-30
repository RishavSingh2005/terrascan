# TERRASCAN 8.0 — Commercial readiness foundation

- Added production OIDC JWT verification using JWKS, RS256, issuer and audience validation.
- Added trusted principal claims (`sub`, `roles`, `org_ids`) and actor fingerprinting for audit events.
- Added fail-closed tenant route allowlisting; unsupported legacy routes are blocked in production rather than exposed without tenant scoping.
- Added production preflight checks requiring PostgreSQL and HTTPS OIDC configuration.
- Updated version to 8.0.0.

This release is not a commercial launch approval. Full tenant-aware provisioning/mutations, database row-level security, independent penetration testing, operations, legal/privacy review and customer pilots remain required. See `docs/COMMERCIAL_READINESS.md`.
