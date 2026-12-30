# TERRASCAN 9.0.2 — PostgreSQL RLS and middleware hardening

- Removed unscoped asset ownership lookups from authentication middleware to avoid conflicts with PostgreSQL FORCE RLS.
- Strengthened RLS policies for relationship endpoints and evidence rows so linked assets must belong to the selected tenant.
- Added tenant RLS to organisation membership records, aligned membership lookup with the verified tenant context, and made membership records read-only to the runtime database role.
- Made audit persistence failure non-fatal to API response delivery.
- Serialised PostgreSQL audit appends and stabilised timestamp hashing across database drivers.
- Strengthened production preflight checks to inspect tenant-policy expressions.
- Added middleware regression coverage and an opt-in live PostgreSQL RLS integration test.

Validation in this environment: 31 passed, 1 skipped. The skipped test requires a live PostgreSQL database; live PostgreSQL integration has not been run here. See `docs/SECURITY_REVIEW_9.0.2.md`.

This is not a security certification or commercial launch approval.
