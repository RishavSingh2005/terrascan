"""Add hash-linked request audit events."""
from alembic import op
import sqlalchemy as sa
revision = "0003_audit_trail"
down_revision = "0002_cpe_intel"
branch_labels = None
depends_on = None
def upgrade():
    op.create_table("audit_events",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("request_id", sa.String(64), nullable=False),
        sa.Column("method", sa.String(10), nullable=False),
        sa.Column("path", sa.String(500), nullable=False),
        sa.Column("status_code", sa.Integer(), nullable=False),
        sa.Column("actor_fingerprint", sa.String(64), nullable=False, server_default="anonymous"),
        sa.Column("previous_hash", sa.String(64), nullable=False),
        sa.Column("event_hash", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False))
    op.create_index("ix_audit_events_request_id", "audit_events", ["request_id"], unique=True)
    op.create_index("ix_audit_events_event_hash", "audit_events", ["event_hash"])
def downgrade():
    op.drop_index("ix_audit_events_event_hash", table_name="audit_events")
    op.drop_index("ix_audit_events_request_id", table_name="audit_events")
    op.drop_table("audit_events")
