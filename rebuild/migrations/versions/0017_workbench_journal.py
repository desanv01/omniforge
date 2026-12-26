"""Portable case records and local operation receipts. No background activation."""
from alembic import op

revision = "0017_workbench_journal"
down_revision = "0016_workbench"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("""CREATE TABLE workbench_records (
        workspace_id uuid NOT NULL REFERENCES workbench_spaces(id),
        case_id uuid NOT NULL REFERENCES cases(id),
        owner_id uuid NOT NULL REFERENCES principals(id),
        id uuid NOT NULL, generation integer NOT NULL CHECK (generation > 0),
        entry jsonb NOT NULL CHECK(jsonb_typeof(entry)='object'),
        operation_hash char(64) NOT NULL, request_hash char(64) NOT NULL,
        PRIMARY KEY(case_id,id), UNIQUE(case_id,generation),
        UNIQUE(case_id,owner_id,operation_hash))""")


def downgrade():
    raise RuntimeError("Preserve the Workbench profile and return to the earlier copy")
