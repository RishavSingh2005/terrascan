"""Live PostgreSQL RLS integration tests.

Set TERRASCAN_TEST_POSTGRES_APP_URL to a migrated, non-superuser, non-BYPASSRLS
runtime-role URL. The test creates temporary tenant records and verifies row
visibility plus database-level rejection of cross-tenant relationship/evidence
writes. It is intentionally skipped when no live PostgreSQL URL is configured.
"""
import os
import uuid
import pytest

APP_URL = os.getenv("TERRASCAN_TEST_POSTGRES_APP_URL")
pytestmark = pytest.mark.skipif(not APP_URL, reason="live PostgreSQL test URL not configured")


def test_postgres_rls_isolation_and_cross_tenant_write_rejection():
    from sqlalchemy import create_engine, text
    from sqlalchemy.exc import DBAPIError

    engine = create_engine(APP_URL, pool_pre_ping=True)
    suffix = uuid.uuid4().hex[:12]
    try:
        with engine.connect() as conn:
            transaction = conn.begin()
            try:
                role = conn.execute(text("SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname=current_user")).one()
                assert not role.rolsuper and not role.rolbypassrls
                can_write_memberships = conn.execute(text("SELECT has_table_privilege(current_user, 'public.organisation_memberships', 'INSERT,UPDATE,DELETE')")).scalar_one()
                assert not can_write_memberships
                for table in ("assets", "asset_relationships", "evidence", "observations", "software_components", "organisation_memberships"):
                    state = conn.execute(text("SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE oid=to_regclass(:t)"), {"t": f"public.{table}"}).one()
                    assert state.relrowsecurity and state.relforcerowsecurity
                org1 = conn.execute(text("INSERT INTO organisations(name, created_at) VALUES (:n, now()) RETURNING id"), {"n": f"RLS-A-{suffix}"}).scalar_one()
                org2 = conn.execute(text("INSERT INTO organisations(name, created_at) VALUES (:n, now()) RETURNING id"), {"n": f"RLS-B-{suffix}"}).scalar_one()
                conn.execute(text("SELECT set_config('terrascan.organisation_id', :v, true)"), {"v": str(org1)})
                asset1 = conn.execute(text("INSERT INTO assets(organisation_id, asset_type, value, criticality, notes, authorised, created_at) VALUES (:o, 'domain', :v, 3, '', true, now()) RETURNING id"), {"o": org1, "v": f"a-{suffix}.test"}).scalar_one()
                conn.execute(text("SELECT set_config('terrascan.organisation_id', :v, true)"), {"v": str(org2)})
                asset2 = conn.execute(text("INSERT INTO assets(organisation_id, asset_type, value, criticality, notes, authorised, created_at) VALUES (:o, 'domain', :v, 3, '', true, now()) RETURNING id"), {"o": org2, "v": f"b-{suffix}.test"}).scalar_one()
                conn.execute(text("SELECT set_config('terrascan.organisation_id', :v, true)"), {"v": str(org1)})
                visible = conn.execute(text("SELECT id FROM assets WHERE id IN (:a, :b) ORDER BY id"), {"a": asset1, "b": asset2}).scalars().all()
                assert visible == [asset1]

                # Database policy must reject a relation row whose target asset belongs
                # to another tenant, even if the row's organisation_id is tenant A.
                with pytest.raises(DBAPIError):
                    with conn.begin_nested():
                        conn.execute(text("""INSERT INTO asset_relationships
                            (organisation_id, source_asset_id, target_asset_id, relation_type, confidence, source, evidence_ref, valid_from, created_at)
                            VALUES (:o, :a, :b, 'cross-tenant-test', 0.5, 'test', '', now(), now())"""),
                            {"o": org1, "a": asset1, "b": asset2})
                # Evidence cannot point at an asset owned by another organisation.
                with pytest.raises(DBAPIError):
                    with conn.begin_nested():
                        conn.execute(text("""INSERT INTO evidence
                            (organisation_id, asset_id, evidence_type, source, source_uri, content, content_sha256, confidence, observed_at, ingested_at)
                            VALUES (:o, :a, 'test', 'test', '', '', :h, 0.5, now(), now())"""),
                            {"o": org1, "a": asset2, "h": "0" * 64})
            finally:
                transaction.rollback()
    finally:
        engine.dispose()
