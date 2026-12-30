# TERRASCAN 7.0 — Auditability Foundation

## New
- Persistent request audit events for protected API routes.
- Hash-linked event chain (`previous_hash`, `event_hash`) using SHA-256.
- `GET /audit/events?limit=100` to inspect recent metadata-only events.
- `GET /audit/verify` to validate the stored chain.

## Privacy and security design
- Audit records do not store request bodies, API-key values, or query strings.
- The actor field is a one-way SHA-256 fingerprint of the supplied API key; it is not a user identity.
- Hash chaining makes some modifications detectable, but a privileged database operator can rewrite the entire chain. Use remote append-only/WORM logging for stronger assurance.
- Existing shared API-key authentication remains a development gate, not OIDC, MFA, RBAC, or tenant isolation.

## Run
1. Install dependencies: `pip install -e ".[dev]"`
2. Configure `TERRASCAN_API_KEY` with a long random secret.
3. Apply migrations: `alembic upgrade head`
4. Start API: `uvicorn terrascan.api:app --reload`
5. Inspect `/audit/events` and `/audit/verify` with the configured `X-API-Key` header.

## Not production-certified
No independent penetration test, external immutable log sink, OIDC/MFA, tenant-aware authorisation, or production deployment review is included.
