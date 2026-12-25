"""Opt-in case-scoped append-only defense records and attempt fences."""
from alembic import op

revision = "0013_defense_workspace"
down_revision = "0012_ai_journal"
branch_labels = None
depends_on = None


def upgrade():
    # Bytea retains exact canonical bytes, including strict numbers and Unicode.
    # A series starts at its own ID. Later records append under an explicit
    # case-row lock. Import remaps custody, never the evidence references.
    op.execute("""CREATE TABLE defense_entries (
        id uuid PRIMARY KEY,
        case_id uuid NOT NULL REFERENCES cases(id),
        owner_id uuid NOT NULL REFERENCES principals(id),
        series_id uuid NOT NULL,
        revision integer NOT NULL CHECK (revision BETWEEN 1 AND 256),
        kind varchar(48) NOT NULL,
        title text NOT NULL CHECK (length(title) BETWEEN 1 AND 256),
        parent_id uuid,
        digest char(64) NOT NULL,
        body bytea NOT NULL CHECK (octet_length(body) BETWEEN 2 AND 2621440),
        created_at timestamptz NOT NULL,
        restored boolean NOT NULL DEFAULT false,
        UNIQUE (case_id, id),
        UNIQUE (case_id, series_id, revision),
        CHECK ((series_id=id) = (revision=1)),
        FOREIGN KEY (case_id, series_id) REFERENCES defense_entries(case_id,id),
        FOREIGN KEY (case_id, parent_id) REFERENCES defense_entries(case_id,id)
    )""")
    op.execute("CREATE INDEX defense_entries_recent ON defense_entries(case_id,kind,created_at DESC,id)")
    op.execute("""CREATE TABLE defense_operations (
        id uuid PRIMARY KEY,
        case_id uuid NOT NULL REFERENCES cases(id),
        owner_id uuid NOT NULL REFERENCES principals(id),
        action varchar(48) NOT NULL,
        key_hash char(64) NOT NULL,
        request_digest char(64) NOT NULL,
        state varchar(24) NOT NULL CHECK (state IN (
            'previewed','awaiting_confirmation','reserved','running','staged','committed',
            'paused','stopping','canceled','failed','stale','blocked','unknown')),
        generation integer NOT NULL DEFAULT 1 CHECK (generation > 0),
        entry_id uuid,
        scope bytea NOT NULL CHECK (octet_length(scope) BETWEEN 2 AND 262144),
        created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
        updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
        UNIQUE (case_id, owner_id, action, key_hash),
        FOREIGN KEY (case_id, entry_id) REFERENCES defense_entries(case_id,id)
    )""")
    op.execute("""CREATE TABLE defense_events (
        operation_id uuid NOT NULL REFERENCES defense_operations(id),
        sequence integer NOT NULL CHECK (sequence > 0),
        phase varchar(48) NOT NULL,
        created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
        PRIMARY KEY (operation_id, sequence)
    )""")
    op.execute("""CREATE TABLE defense_exposures (
        case_id uuid NOT NULL REFERENCES cases(id),
        sha256 char(64) NOT NULL,
        first_action varchar(48) NOT NULL,
        first_at timestamptz NOT NULL DEFAULT clock_timestamp(),
        PRIMARY KEY (case_id, sha256)
    )""")


def downgrade():
    raise RuntimeError("Preserve the defense profile and restore into a separate database")
