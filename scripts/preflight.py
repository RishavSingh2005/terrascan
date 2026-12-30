"""Fail-closed checks for a production deployment configuration."""
import os
import sys
from urllib.parse import urlparse
from sqlalchemy import create_engine, text

errors = []
if os.getenv("TERRASCAN_ENV", "development").lower() != "production":
    errors.append("TERRASCAN_ENV must be production")
for key in ("TERRASCAN_OIDC_ISSUER", "TERRASCAN_OIDC_AUDIENCE", "TERRASCAN_OIDC_JWKS_URL"):
    if not os.getenv(key):
        errors.append(f"{key} is required")
if os.getenv("TERRASCAN_OIDC_ISSUER") and urlparse(os.getenv("TERRASCAN_OIDC_ISSUER")).scheme != "https":
    errors.append("OIDC issuer must use HTTPS")
if os.getenv("TERRASCAN_OIDC_JWKS_URL") and urlparse(os.getenv("TERRASCAN_OIDC_JWKS_URL")).scheme != "https":
    errors.append("OIDC JWKS URL must use HTTPS")
db = os.getenv("TERRASCAN_DATABASE_URL", "")
if not db.startswith("postgresql"):
    errors.append("Production requires PostgreSQL; SQLite is development/test only")
else:
    try:
        engine = create_engine(db, pool_pre_ping=True)
        with engine.connect() as conn:
            role = conn.execute(text("""SELECT r.rolsuper, r.rolbypassrls
                FROM pg_roles r WHERE r.rolname = current_user""")).one()
            if role.rolsuper or role.rolbypassrls:
                errors.append("Runtime database role must not be superuser or BYPASSRLS")
            if conn.execute(text("SELECT to_regclass('public.organisation_memberships')")).scalar() is None:
                errors.append("Tenant membership migration is missing; run migrations before preflight")
            protected = ("assets", "asset_relationships", "evidence", "observations", "software_components", "organisation_memberships")
            states = conn.execute(text("""
                SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity
                FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = 'public' AND c.relname = ANY(:tables)
            """), {"tables": list(protected)}).all()
            state_by_name = {row.relname: row for row in states}
            for table in protected:
                state = state_by_name.get(table)
                if state is None or not state.relrowsecurity or not state.relforcerowsecurity:
                    errors.append(f"RLS is not enabled and forced on {table}")
            policies = conn.execute(text("""
                SELECT tablename, qual, with_check FROM pg_policies
                WHERE schemaname = 'public' AND policyname IN
                ('terrascan_tenant_isolation', 'terrascan_asset_tenant_isolation')
            """)).all()
            policy_by_table = {row.tablename: row for row in policies}
            can_write_memberships = conn.execute(text("SELECT has_table_privilege(current_user, 'public.organisation_memberships', 'INSERT,UPDATE,DELETE')")).scalar()
            if can_write_memberships:
                errors.append("Runtime database role must not be able to modify organisation memberships")
            for table in protected:
                policy = policy_by_table.get(table)
                if policy is None:
                    errors.append(f"Tenant RLS policy is missing on {table}")
                    continue
                if not policy.qual or not policy.with_check or "terrascan.organisation_id" not in policy.qual or "terrascan.organisation_id" not in policy.with_check:
                    errors.append(f"Tenant context is not enforced for reads and writes on {table}")
                if table in ("asset_relationships", "evidence") and ("EXISTS" not in (policy.qual or "") or "EXISTS" not in (policy.with_check or "")):
                    errors.append(f"Cross-tenant asset reference checks are missing on {table}")
        engine.dispose()
    except Exception as exc:
        errors.append(f"Runtime database role preflight failed: {type(exc).__name__}")
if errors:
    print("PRODUCTION PREFLIGHT FAILED")
    for error in errors:
        print(f" - {error}")
    sys.exit(1)
print("PRODUCTION PREFLIGHT PASSED: configuration and runtime-role checks only; not a security certification")
