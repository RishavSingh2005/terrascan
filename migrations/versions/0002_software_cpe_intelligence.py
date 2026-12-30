"""Add observed software inventory and sourced CPE applicability criteria."""
from alembic import op
import sqlalchemy as sa

revision = "0002_cpe_intel"
down_revision = "0001_initial"
branch_labels = None
depends_on = None

def upgrade():
    op.create_table(
        "software_components",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("asset_id", sa.Integer(), sa.ForeignKey("assets.id", ondelete="CASCADE"), nullable=False),
        sa.Column("cpe23", sa.String(1000), nullable=False),
        sa.Column("version", sa.String(200), nullable=False, server_default=""),
        sa.Column("source", sa.String(200), nullable=False, server_default="analyst"),
        sa.Column("evidence_ref", sa.String(500), nullable=False, server_default=""),
        sa.Column("confidence", sa.Float(), nullable=False, server_default="0.5"),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("asset_id", "cpe23", "source"),
    )
    op.create_index("ix_software_components_asset_id", "software_components", ["asset_id"])
    op.create_index("ix_software_components_cpe23", "software_components", ["cpe23"])
    op.create_table(
        "vulnerability_cpe_criteria",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("cve_id", sa.String(30), sa.ForeignKey("vulnerabilities.cve_id", ondelete="CASCADE"), nullable=False),
        sa.Column("affected_cpe23", sa.String(1000), nullable=False),
        sa.Column("source", sa.String(300), nullable=False),
        sa.Column("source_uri", sa.String(1000), nullable=False, server_default=""),
        sa.Column("evidence_ref", sa.String(500), nullable=False, server_default=""),
        sa.Column("confidence", sa.Float(), nullable=False, server_default="0.7"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_vulnerability_cpe_criteria_cve_id", "vulnerability_cpe_criteria", ["cve_id"])

def downgrade():
    op.drop_index("ix_vulnerability_cpe_criteria_cve_id", table_name="vulnerability_cpe_criteria")
    op.drop_table("vulnerability_cpe_criteria")
    op.drop_index("ix_software_components_cpe23", table_name="software_components")
    op.drop_index("ix_software_components_asset_id", table_name="software_components")
    op.drop_table("software_components")
