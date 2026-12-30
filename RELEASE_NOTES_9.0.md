# TERRASCAN 9.0 — Tenant isolation foundation

- Added persistent organisation membership records keyed by exact OIDC subject.
- Added viewer/analyst/admin/owner role checks for tenant write operations.
- Added mandatory `X-Organisation-ID` tenant selection in production and cross-checks against signed OIDC claims plus active database membership.
- Added PostgreSQL RLS migration for tenant-owned assets, relationships, evidence, observations, and software inventory.
- Added controlled operator membership provisioning script and deployment-role guidance.
- Updated API/package version to 9.0.0.

This is a tenant-isolation foundation, not a security certification or launch approval. RLS requires PostgreSQL and a non-owner, non-BYPASSRLS runtime role. External security testing, customer onboarding/invitations, billing, operations, and legal review remain outstanding.
