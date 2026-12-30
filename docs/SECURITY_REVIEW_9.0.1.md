# TERRASCAN 9.0.1 — Source review record

## Scope reviewed

Reviewed API route guards, OIDC claim parsing, tenant-context setup/cleanup, organisation membership lookup, PostgreSQL RLS migration, production preflight, Docker role separation, and regression tests.

## Issues corrected in 9.0.1

1. Production API import previously called `Base.metadata.create_all`. It is now disabled in production; Alembic is the schema-change mechanism.
2. Tenant-owned create endpoints relied on PostgreSQL RLS to reject a payload organisation that differed from the selected tenant. Explicit API-level equality checks now reject mismatches for assets, relationships, and evidence as well.
3. Malformed organisation identifiers could reach integer conversion and become server errors. Positive-integer validation now occurs in the OIDC claim validator, middleware, and database dependency.
4. Production preflight previously checked migration presence and role privilege flags but not the protected tables' actual RLS state. It now checks enabled/forced RLS and expected policy presence across all five protected tables.
5. Tenant-context documentation described the context as transaction-local, while handlers commit during requests. Documentation now accurately describes session-scoped context and explicit cleanup.

## Validation performed

- Automated suite: 29 passed.
- Python compile check: passed.
- Fresh SQLite Alembic upgrade through revision 0004: passed.
- ZIP integrity: passed.

## Not verified in this environment

- PostgreSQL migration execution and policy behaviour on a live PostgreSQL server.
- RLS behaviour with the exact runtime role, driver, pool, and connection reuse under concurrent requests.
- Full endpoint-by-endpoint penetration test, SAST/DAST, dependency audit, or external security review.
- Operational controls such as backups, restore drills, monitoring, incident response, and disaster recovery.

## Release disposition

9.0.1 is a more carefully guarded development/pilot foundation. It is **not** a commercial launch approval or security certification. Do not load customer-sensitive data or expose the service publicly until the unverified PostgreSQL and external security gates have been completed.
