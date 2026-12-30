"""Add optional NVD-style version-range columns to vulnerability_cpe_criteria.

Revision ID: 0006_cpe_version_ranges
Revises: 0005_rls_hardening
"""
from alembic import op
import sqlalchemy as sa

revision = "0006_cpe_version_ranges"
down_revision = "0005_rls_hardening"
branch_labels = None
depends_on = None

RANGE_COLUMNS = (
    "version_start_including",
    "version_start_excluding",
    "version_end_including",
    "version_end_excluding",
)


def upgrade():
    for col in RANGE_COLUMNS:
        op.add_column("vulnerability_cpe_criteria", sa.Column(col, sa.String(100), nullable=True))


def downgrade():
    with op.batch_alter_table("vulnerability_cpe_criteria") as batch_op:
        for col in reversed(RANGE_COLUMNS):
            batch_op.drop_column(col)
