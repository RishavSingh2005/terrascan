# Security model and deployment gate

## Current controls
- Every non-health API route requires a configured `X-API-Key`; the development placeholder is rejected.
- A process-local sliding-window request limiter is applied to protected API routes.
- Security response headers are added by middleware.
- Asset write operations require explicit authorisation and relationships are constrained to one organisation.
- Evidence content is fingerprinted with SHA-256; content is not returned by the evidence listing endpoint.

## Important limitations
This release is a hardened self-hosted research/pilot foundation, **not a multi-tenant SaaS security boundary**. The shared API key is a deployment gate, not user identity. It does not provide per-user permissions, organisation membership, tenant isolation, SSO, MFA, key rotation, distributed rate limiting, tamper-proof audit storage, or a formal threat-model review. Do not expose it to untrusted networks or store regulated/customer-sensitive data until these controls are implemented and independently assessed.

## Before a customer deployment
1. Put the API behind TLS termination and an identity-aware gateway.
2. Replace the shared key with OIDC/OAuth2 identity, short-lived tokens, MFA and RBAC.
3. Enforce organisation scope in every database query and test cross-tenant access denial.
4. Use PostgreSQL with Alembic migrations, encrypted backups and restore drills.
5. Use a distributed limiter, managed secrets, structured audit events and monitoring.
6. Conduct SAST, dependency scanning, DAST and an independent penetration test.
7. Define retention, deletion, incident response, privacy and data-processing agreements.

## Safe operating scope
Only add assets owned by the organisation or covered by written authorisation. TERRASCAN's public-feed ingestion and graph analysis are passive intelligence features; they do not authorise scanning third-party infrastructure. A graph relationship is an analyst/source observation, not proof of ownership or exploitability.
