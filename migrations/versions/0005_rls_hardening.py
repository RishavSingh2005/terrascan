"""Harden existing tenant RLS policies and protect membership records.

Revision ID: 0005_rls_hardening
Revises: 0004_tenant_membership_rls
"""
from alembic import op
import sqlalchemy as sa

revision = "0005_rls_hardening"
down_revision = "0004_tenant_membership_rls"
branch_labels = None
depends_on = None


def upgrade():
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return
    tenant = "NULLIF(current_setting('terrascan.organisation_id', true), '')::integer"

    # Membership is tenant-scoped too. Runtime can read it for authentication but
    # cannot create, alter, deactivate, or elevate memberships; operator tooling uses
    # a separate privileged migration/admin connection.
    op.execute(sa.text("ALTER TABLE organisation_memberships ENABLE ROW LEVEL SECURITY"))
    op.execute(sa.text("ALTER TABLE organisation_memberships FORCE ROW LEVEL SECURITY"))
    op.execute(sa.text(f"""CREATE POLICY terrascan_tenant_isolation ON organisation_memberships
        USING (organisation_id = {tenant}) WITH CHECK (organisation_id = {tenant})"""))

    # A tenant cannot create relationship edges or evidence references to another
    # tenant's assets even if application-level validation is accidentally omitted.
    relationship_predicate = (
        f"organisation_id = {tenant} "
        f"AND EXISTS (SELECT 1 FROM assets sa WHERE sa.id = asset_relationships.source_asset_id AND sa.organisation_id = {tenant}) "
        f"AND EXISTS (SELECT 1 FROM assets ta WHERE ta.id = asset_relationships.target_asset_id AND ta.organisation_id = {tenant})"
    )
    op.execute(sa.text(f"""ALTER POLICY terrascan_tenant_isolation ON asset_relationships
        USING ({relationship_predicate}) WITH CHECK ({relationship_predicate})"""))

    evidence_predicate = (
        f"organisation_id = {tenant} "
        f"AND (asset_id IS NULL OR EXISTS (SELECT 1 FROM assets a WHERE a.id = evidence.asset_id AND a.organisation_id = {tenant}))"
    )
    op.execute(sa.text(f"""ALTER POLICY terrascan_tenant_isolation ON evidence
        USING ({evidence_predicate}) WITH CHECK ({evidence_predicate})"""))

    op.execute(sa.text("""DO $$ BEGIN
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'terrascan_app') THEN
            EXECUTE 'REVOKE INSERT, UPDATE, DELETE ON organisation_memberships FROM terrascan_app';
        END IF;
    END $$"""))


def downgrade():
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return
    tenant = "NULLIF(current_setting('terrascan.organisation_id', true), '')::integer"
    simple = f"organisation_id = {tenant}"
    op.execute(sa.text(f"""ALTER POLICY terrascan_tenant_isolation ON asset_relationships
        USING ({simple}) WITH CHECK ({simple})"""))
    op.execute(sa.text(f"""ALTER POLICY terrascan_tenant_isolation ON evidence
        USING ({simple}) WITH CHECK ({simple})"""))
    op.execute(sa.text("DROP POLICY IF EXISTS terrascan_tenant_isolation ON organisation_memberships"))
    op.execute(sa.text("ALTER TABLE organisation_memberships NO FORCE ROW LEVEL SECURITY"))
    op.execute(sa.text("ALTER TABLE organisation_memberships DISABLE ROW LEVEL SECURITY"))
    op.execute(sa.text("""DO $$ BEGIN
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'terrascan_app') THEN
            EXECUTE 'GRANT INSERT, UPDATE, DELETE ON organisation_memberships TO terrascan_app';
        END IF;
    END $$"""))
