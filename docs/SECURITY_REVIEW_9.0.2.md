# TERRASCAN 9.0.2 — Security review and validation record

## Scope

Source review focused on OIDC request authorisation, tenant selection, PostgreSQL row-level security (RLS), database-backed audit persistence, and deployment preflight checks. This is an internal engineering review, not an independent penetration test or certification.

## Findings corrected

1. **Unscoped asset lookup in authentication middleware.** Middleware queried `/assets/{id}` with a database session that did not set the PostgreSQL tenant context. With `FORCE ROW LEVEL SECURITY`, valid rows could be hidden and legitimate requests denied. Removed this middleware query. The authenticated request now reaches the database dependency, which validates token organisation claim and active database membership; tenant-scoped queries run with the selected RLS context.
2. **Cross-tenant foreign-key references were not fully constrained by RLS.** The relationship policy checked only its `organisation_id`, and evidence policy did not verify that a linked asset belonged to that organisation. Updated policies to require relationship source/target assets and linked evidence assets to belong to the selected tenant. Organisation membership rows are now tenant-scoped by RLS too; the verified tenant context is set before the membership lookup. The runtime role is read-only for membership records; provisioning requires a separate privileged PostgreSQL URL.
3. **Audit-store connection failure could fail an otherwise valid API response.** Moved audit session creation inside the best-effort error boundary so audit persistence failures do not become unhandled request errors.
4. **Production preflight checked policy names but not policy expressions.** It now checks read and write expressions include the tenant context and that relationship/evidence policies contain linked-asset predicates.
5. **Concurrent audit appends could fork the hash chain, and PostgreSQL timestamp round-trips could alter the hashed representation.** PostgreSQL appends now use a transaction-scoped advisory lock, and timestamps are normalised to a stable UTC representation before hashing and verification.

## Validation in this environment

- Python compile check: passed.
- Automated suite: 31 passed, 1 skipped.
- The skipped test is `tests/test_postgres_rls_integration.py`; it requires `TERRASCAN_TEST_POSTGRES_APP_URL` pointing to a migrated PostgreSQL database using the non-superuser, non-BYPASSRLS runtime role.
- Live PostgreSQL integration was **not executed**: this environment has no Docker, PostgreSQL server/client, or configured PostgreSQL test URL.

## Live PostgreSQL integration test

After applying migrations to an isolated test database and configuring a non-superuser runtime role:

```powershell
$env:TERRASCAN_TEST_POSTGRES_APP_URL = "postgresql+psycopg://terrascan_app:<test-password>@localhost:5432/terrascan_test"
pytest -q tests/test_postgres_rls_integration.py
```

The test checks runtime role attributes, RLS enabled/forced state, row visibility for two tenants, and database rejection of cross-tenant relationship and evidence writes. Use disposable test data/database; the test creates test organisations and assets.

## Remaining security and launch gates

- Live PostgreSQL test must pass against the exact deployed PostgreSQL major version and runtime role.
- Validate pool reuse, concurrent tenant requests, rollback/error paths, and connection reset behaviour under load.
- Independently test all routes, object-level authorisation, OIDC provider configuration, key rotation, CORS/host/proxy configuration, request-size limits, rate limiting, and denial-of-service resilience.
- The audit chain is still not immutable against a privileged database owner/operator; export or anchor audit digests to an independently controlled immutable store before treating them as tamper-evident evidence.
- Current in-process rate limiting is not distributed; place a gateway/WAF or shared limiter in front of multi-instance deployments.
- Complete monitoring, alerting, backups, restore drills, incident response, privacy/legal review, contracts, billing, and customer support readiness.

**Release status:** security-hardening development build only. Not approved for production customer data, public exposure, or commercial launch. Do not treat passing unit tests as a security certification.
