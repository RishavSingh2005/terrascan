"""Add server-managed tenant membership and PostgreSQL row-level security."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.engine import Connection

revision = "0004_tenant_membership_rls"
down_revision = "0003_audit_trail"
branch_labels = None
depends_on = None

TENANT_TABLES = ("assets", "asset_relationships", "evidence")


def upgrade():
    op.create_table(
        "organisation_memberships",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("organisation_id", sa.Integer(), sa.ForeignKey("organisations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("subject", sa.String(255), nullable=False),
        sa.Column("role", sa.String(30), nullable=False, server_default="viewer"),
        sa.Column("active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("organisation_id", "subject", name="uq_org_membership_subject"),
    )
    op.create_index("ix_organisation_memberships_organisation_id", "organisation_memberships", ["organisation_id"])
    op.create_index("ix_organisation_memberships_subject", "organisation_memberships", ["subject"])
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        for table in TENANT_TABLES:
            # FORCE RLS means table owners are also subject to policies; deploy with a
            # separate non-owner application role (and a migration owner).
            op.execute(sa.text(f'ALTER TABLE "{table}" ENABLE ROW LEVEL SECURITY'))
            op.execute(sa.text(f'ALTER TABLE "{table}" FORCE ROW LEVEL SECURITY'))
            op.execute(sa.text(
                f'''CREATE POLICY terrascan_tenant_isolation ON "{table}"
                USING (organisation_id = NULLIF(current_setting('terrascan.organisation_id', true), '')::integer)
                WITH CHECK (organisation_id = NULLIF(current_setting('terrascan.organisation_id', true), '')::integer)'''
            ))
        # Child rows without organisation_id inherit the tenant boundary via asset ownership.
        for table in ("observations", "software_components"):
            op.execute(sa.text(f'ALTER TABLE "{table}" ENABLE ROW LEVEL SECURITY'))
            op.execute(sa.text(f'ALTER TABLE "{table}" FORCE ROW LEVEL SECURITY'))
            op.execute(sa.text(f'''CREATE POLICY terrascan_asset_tenant_isolation ON "{table}"
                USING (EXISTS (SELECT 1 FROM assets a WHERE a.id = "{table}".asset_id
                    AND a.organisation_id = NULLIF(current_setting('terrascan.organisation_id', true), '')::integer))
                WITH CHECK (EXISTS (SELECT 1 FROM assets a WHERE a.id = "{table}".asset_id
                    AND a.organisation_id = NULLIF(current_setting('terrascan.organisation_id', true), '')::integer))'''))


        # Compose creates a separate non-owner runtime role. Other deployments may
        # use a differently named role and must apply equivalent grants themselves.
        op.execute(sa.text("""DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'terrascan_app') THEN
                EXECUTE 'GRANT USAGE ON SCHEMA public TO terrascan_app';
                EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO terrascan_app';
                EXECUTE 'GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO terrascan_app';
                EXECUTE format('ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO terrascan_app', current_user);
                EXECUTE format('ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO terrascan_app', current_user);
            END IF;
        END $$"""))


def downgrade():
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        for table in TENANT_TABLES:
            op.execute(sa.text(f'DROP POLICY IF EXISTS terrascan_tenant_isolation ON "{table}"'))
        for table in ("observations", "software_components"):
            op.execute(sa.text(f'DROP POLICY IF EXISTS terrascan_asset_tenant_isolation ON "{table}"'))
            op.execute(sa.text(f'ALTER TABLE "{table}" NO FORCE ROW LEVEL SECURITY'))
            op.execute(sa.text(f'ALTER TABLE "{table}" DISABLE ROW LEVEL SECURITY'))
        for table in TENANT_TABLES:
            op.execute(sa.text(f'ALTER TABLE "{table}" NO FORCE ROW LEVEL SECURITY'))
            op.execute(sa.text(f'ALTER TABLE "{table}" DISABLE ROW LEVEL SECURITY'))
    op.drop_index("ix_organisation_memberships_subject", table_name="organisation_memberships")
    op.drop_index("ix_organisation_memberships_organisation_id", table_name="organisation_memberships")
    op.drop_table("organisation_memberships")
