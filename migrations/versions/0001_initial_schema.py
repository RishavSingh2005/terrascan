"""Initial TERRASCAN 4.0 schema.

Revision ID: 0001_initial
"""
from alembic import op
from terrascan.db import Base
from terrascan import models  # noqa: F401

revision = "0001_initial"
down_revision = None
branch_labels = None
depends_on = None

def upgrade():
    # Keep this revision frozen to the original schema; later tables belong to later revisions.
    legacy = [table for table in Base.metadata.sorted_tables
              if table.name not in {"software_components", "vulnerability_cpe_criteria", "audit_events", "organisation_memberships"}]
    Base.metadata.create_all(bind=op.get_bind(), tables=legacy)

def downgrade():
    Base.metadata.drop_all(bind=op.get_bind())
