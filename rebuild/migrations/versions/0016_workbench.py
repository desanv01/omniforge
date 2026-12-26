"""Isolated Workbench edition. Reserve one local workspace per paired owner."""
from alembic import op

revision = "0016_workbench"
down_revision = "0015_review_journal"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("""CREATE TABLE workbench_spaces (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        owner_id uuid NOT NULL UNIQUE REFERENCES principals(id),
        generation uuid NOT NULL DEFAULT gen_random_uuid(),
        enabled boolean NOT NULL DEFAULT true,
        created_at timestamptz NOT NULL DEFAULT clock_timestamp())""")


def downgrade():
    raise RuntimeError("Restore an independent compatible backup")
