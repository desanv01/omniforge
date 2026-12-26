"""Local Workbench sessions. Do not resume authority from a backup."""
from alembic import op

revision = "0019_workbench_sessions"
down_revision = "0018_workbench_documents"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("""CREATE TABLE workbench_tasks (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL REFERENCES workbench_spaces(id),
    owner_id uuid NOT NULL REFERENCES principals(id),
    case_id uuid NOT NULL REFERENCES cases(id),
    workspace_generation uuid NOT NULL, grant_id uuid NOT NULL,
    case_revision integer NOT NULL CHECK (case_revision > 0),
    generation integer NOT NULL CHECK (generation >= 0),
    binding char(64) NOT NULL, approval_digest char(64) NOT NULL,
    profile text NOT NULL CHECK (profile IN ('local','lab','simulated')),
    status text NOT NULL CHECK (status IN ('planned','running','cancel_requested',
        'cleanup_pending','canceled','expired','interrupted','failed','completed')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    deadline timestamptz, lease_id uuid UNIQUE,
    events jsonb NOT NULL CHECK (jsonb_typeof(events)='array'),
    operations jsonb NOT NULL CHECK (jsonb_typeof(operations)='object')
)""")
    op.execute("""CREATE TABLE workbench_connections (
    case_id uuid NOT NULL REFERENCES cases(id),
    owner_id uuid NOT NULL REFERENCES principals(id),
    connector text NOT NULL, scope_hash char(64) NOT NULL,
    consent_version bigint NOT NULL CHECK (consent_version > 0),
    state text NOT NULL CHECK (state IN ('enabled','paused','disabled','revoked')),
    position bigint NOT NULL DEFAULT 0 CHECK (position >= 0),
    pending jsonb CHECK (jsonb_typeof(pending)='object'),
    PRIMARY KEY (case_id,owner_id,connector)
)""")
    op.execute("""CREATE TABLE workbench_connection_ops (
    case_id uuid NOT NULL REFERENCES cases(id),
    owner_id uuid NOT NULL REFERENCES principals(id),
    operation_hash char(64) NOT NULL, request_hash char(64) NOT NULL,
    connector text NOT NULL, scope_hash char(64) NOT NULL, consent_version bigint NOT NULL,
    outcome text NOT NULL, preview_id uuid, at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (case_id,owner_id,operation_hash)
)""")
    op.execute("""CREATE TABLE workbench_sync (
    id uuid PRIMARY KEY, case_id uuid NOT NULL REFERENCES cases(id),
    owner_id uuid NOT NULL REFERENCES principals(id),
    connector text NOT NULL, scope_hash char(64) NOT NULL, consent_version bigint NOT NULL,
    event_hash char(64) NOT NULL, at timestamptz NOT NULL DEFAULT clock_timestamp(),
    seen boolean NOT NULL DEFAULT false,
    UNIQUE (case_id,owner_id,connector,event_hash)
)""")
    op.execute("""CREATE TABLE workbench_outbox (
    id uuid PRIMARY KEY, case_id uuid NOT NULL REFERENCES cases(id),
    owner_id uuid NOT NULL REFERENCES principals(id),
    connector text NOT NULL, scope_hash char(64) NOT NULL, consent_version bigint NOT NULL,
    event_hash char(64) NOT NULL, at timestamptz NOT NULL DEFAULT clock_timestamp(),
    seen boolean NOT NULL DEFAULT false,
    UNIQUE (case_id,owner_id,connector,event_hash)
)""")
    op.execute("""CREATE TABLE workbench_inbox (
    id uuid PRIMARY KEY, case_id uuid NOT NULL REFERENCES cases(id),
    owner_id uuid NOT NULL REFERENCES principals(id),
    connector text NOT NULL, scope_hash char(64) NOT NULL, consent_version bigint NOT NULL,
    event_hash char(64) NOT NULL, at timestamptz NOT NULL DEFAULT clock_timestamp(),
    seen boolean NOT NULL DEFAULT false,
    UNIQUE (case_id,owner_id,connector,event_hash)
)""")
    op.execute("""CREATE TABLE workbench_ide_leases (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL REFERENCES workbench_spaces(id),
    owner_id uuid NOT NULL REFERENCES principals(id),
    case_id uuid NOT NULL REFERENCES cases(id),
    workspace_generation uuid NOT NULL, grant_id uuid NOT NULL,
    case_revision integer NOT NULL CHECK (case_revision > 0),
    generation integer NOT NULL CHECK (generation >= 0),
    binding char(64) NOT NULL, approval_digest char(64) NOT NULL,
    source jsonb NOT NULL CHECK (jsonb_typeof(source)='object'),
    deadline timestamptz NOT NULL,
    status text NOT NULL CHECK (status IN ('planned','starting','running','cleanup_pending',
        'expired','closed','failed','interrupted','published')),
    preview_sha256 char(64), copy_id uuid,
    operations jsonb NOT NULL CHECK (jsonb_typeof(operations)='object')
)""")


def downgrade():
    raise RuntimeError("Preserve the Workbench profile and return to the earlier copy")
