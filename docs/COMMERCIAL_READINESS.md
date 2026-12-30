# TERRASCAN 8.0 — Commercial readiness foundation

## What changed
- OIDC JWT validation in production mode using an issuer, audience and JWKS endpoint.
- RS256-only token verification; validates issuer, audience, expiry, issued-at and subject.
- Principal claims are accepted only from a verified token. Expected claims: `sub`, `roles` (string array), and `org_ids` (string/integer array).
- Explicit fail-closed production route allowlist. Organisation-scoped read routes require a matching `org_ids` claim; asset-ID routes resolve the asset's organisation before allowing access. Global vulnerability feed reads remain available. Platform-admin-only actions require `platform_admin`.
- Metadata-only audit actor fingerprints now hash the verified OIDC subject, never persist the bearer token.
- Production preflight checks HTTPS OIDC endpoints and PostgreSQL configuration.

## Important limitations — not a commercial launch approval
This is an authentication and deployment-hardening foundation, not complete multi-tenant SaaS. Legacy create/update endpoints are deliberately blocked in production until tenant-aware provisioning and mutation handlers are implemented. Observation listing and some global analytics are blocked rather than risk cross-tenant disclosure. The `org_ids` claim must be issued by a trusted identity provider; it must never be accepted from client-controlled headers or request bodies. There is no self-service tenant provisioning, billing, customer support workflow, backup/restore drill, external security assessment, or SLA yet.

## Production configuration
Set `TERRASCAN_ENV=production`, `TERRASCAN_OIDC_ISSUER`, `TERRASCAN_OIDC_AUDIENCE`, `TERRASCAN_OIDC_JWKS_URL`, and `TERRASCAN_DATABASE_URL` to PostgreSQL. Configure the IdP to issue `roles` and `org_ids` claims. Put the service behind a managed TLS reverse proxy/WAF with rate limiting, request-size limits, access logs, and network restrictions. Run `python scripts/preflight.py` before deployment.

## Required before paid customer launch
1. Complete tenant-scoped create/update/delete APIs and organisation provisioning.
2. Add DB-enforced tenant constraints / row-level security and test cross-tenant isolation for every route.
3. Add admin console, customer onboarding, billing, retention/deletion controls and support procedures.
4. Add managed secrets, backups, restore tests, monitoring/alerting, incident response and disaster recovery.
5. Run SAST, dependency/container scans, DAST, independent penetration test and remediate findings.
6. Validate data licences, privacy terms, DPDP Act obligations (India), customer contracts, DPA, security policy and SLA with qualified counsel.
7. Pilot with authorised customer assets and publish measured accuracy/false-positive and availability results.

## Security notes
- OIDC authentication does not itself establish tenant isolation; route guards are a temporary fail-closed control.
- The audit hash chain is not immutable against a privileged database operator. Export to independently controlled append-only storage for stronger assurance.
- Rate limiting remains process-local; use a gateway/WAF or shared distributed limiter for multi-instance deployments.
- Never run unauthenticated scans or collect data for assets without written authorisation.
