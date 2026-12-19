"""Opt-in single-attempt AI operations, separate from synthetic run consumers."""
from alembic import op

revision = "0012_ai_journal"
down_revision = "0011_case_notes"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("""CREATE TABLE ai_owner_memory (
        id uuid PRIMARY KEY,
        owner_id uuid NOT NULL REFERENCES principals(id),
        case_id uuid NOT NULL REFERENCES cases(id),
        text text NOT NULL CHECK (length(text) BETWEEN 1 AND 2000),
        supersedes uuid, expires_at timestamptz, retired_at timestamptz,
        created_at timestamptz NOT NULL DEFAULT clock_timestamp())""")
    op.execute("CREATE INDEX ai_memory_scope ON ai_owner_memory(owner_id,case_id,created_at)")
    op.execute("""CREATE TABLE ai_evidence_sets (
        id uuid PRIMARY KEY,
        owner_id uuid NOT NULL REFERENCES principals(id),
        case_id uuid NOT NULL REFERENCES cases(id),
        case_revision integer NOT NULL CHECK(case_revision > 0),
        title text NOT NULL CHECK(length(title) BETWEEN 1 AND 120),
        passages jsonb NOT NULL CHECK (jsonb_typeof(passages)='array' AND
          jsonb_array_length(passages) BETWEEN 1 AND 8 AND octet_length(passages::text)<=8192),
        created_at timestamptz NOT NULL DEFAULT clock_timestamp())""")
    op.execute("CREATE INDEX ai_sets_scope ON ai_evidence_sets(owner_id,case_id,created_at)")
    op.execute("""CREATE TABLE ai_threads (
        id uuid PRIMARY KEY,
        owner_id uuid NOT NULL REFERENCES principals(id),
        scope text NOT NULL CHECK (scope IN ('case','standalone')),
        case_id uuid REFERENCES cases(id),
        title text NOT NULL CHECK (length(title) BETWEEN 1 AND 200),
        archived boolean NOT NULL DEFAULT false,
        deleted boolean NOT NULL DEFAULT false,
        created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
        updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
        UNIQUE (owner_id,id),
        CHECK ((scope='case') = (case_id IS NOT NULL)))""")
    op.execute("CREATE INDEX ai_history ON ai_threads(owner_id,case_id,updated_at DESC) WHERE NOT deleted")
    op.execute("""CREATE TABLE ai_previews (
        id uuid PRIMARY KEY,
        owner_id uuid NOT NULL REFERENCES principals(id),
        session_hash text NOT NULL CHECK (session_hash ~ '^[0-9a-f]{64}$'),
        scope text NOT NULL CHECK (scope IN ('case','standalone','diagnostic')),
        case_id uuid REFERENCES cases(id),
        thread_id uuid,
        parent_id uuid,
        branch boolean NOT NULL,
        role text NOT NULL CHECK (role IN ('investigator','verifier','reporter','chat','diagnostic')),
        question text CHECK (length(question) BETWEEN 1 AND 16000),
        body bytea CHECK (octet_length(body) BETWEEN 1 AND 1048576),
        body_sha256 text NOT NULL CHECK (body_sha256 ~ '^[0-9a-f]{64}$'),
        pins jsonb NOT NULL CHECK (jsonb_typeof(pins)='object'),
        reserve_micros integer NOT NULL CHECK (reserve_micros BETWEEN 1 AND 50000),
        expires_at timestamptz NOT NULL DEFAULT clock_timestamp() + interval '10 minutes',
        consumed_at timestamptz,
        UNIQUE (owner_id,id),
        FOREIGN KEY (owner_id,thread_id) REFERENCES ai_threads(owner_id,id),
        CHECK ((scope='case') = (case_id IS NOT NULL)),
        CHECK ((scope='diagnostic') = (role='diagnostic')),
        CHECK (NOT branch OR parent_id IS NOT NULL),
        CHECK (consumed_at IS NULL OR body IS NULL))""")
    op.execute("CREATE INDEX ai_expiry ON ai_previews(expires_at) WHERE body IS NOT NULL")
    # Exactly one attempt per approved body. The queued row is the outbox.
    # The same row owns the lease, reservation and final settlement, so an
    # additional attempt can never be hidden behind an existing approval.
    op.execute("""CREATE TABLE ai_operations (
        id uuid PRIMARY KEY,
        owner_id uuid NOT NULL,
        preview_id uuid NOT NULL UNIQUE,
        key_hash text NOT NULL CHECK (key_hash ~ '^[0-9a-f]{64}$'),
        investigation_id uuid NOT NULL,
        thread_id uuid,
        status text NOT NULL CHECK (status IN ('queued','leased','running','completed','failed',
            'expired','uncertain','reconciled','paused','canceled')),
        reason text CHECK (reason ~ '^[a-zA-Z0-9_.-]{1,96}$'),
        fence bigint NOT NULL DEFAULT 0 CHECK (fence >= 0),
        lease_until timestamptz,
        sequence integer NOT NULL DEFAULT 0,
        dispatched_at timestamptz,
        closed_at timestamptz,
        settled_at timestamptz,
        cost_micros bigint CHECK (cost_micros >= 0),
        usage jsonb,
        result jsonb,
        review jsonb,
        promoted boolean NOT NULL DEFAULT false,
        deleted boolean NOT NULL DEFAULT false,
        created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
        UNIQUE (owner_id,id),
        UNIQUE (owner_id,key_hash),
        FOREIGN KEY (owner_id,preview_id) REFERENCES ai_previews(owner_id,id),
        FOREIGN KEY (owner_id,thread_id) REFERENCES ai_threads(owner_id,id),
        CHECK (result IS NULL OR status='completed'),
        CHECK (status <> 'completed' OR (settled_at IS NOT NULL AND (deleted OR result IS NOT NULL))),
        CHECK ((settled_at IS NULL) = (cost_micros IS NULL)),
        CHECK (settled_at IS NULL OR closed_at IS NOT NULL),
        CHECK (dispatched_at IS NULL OR fence > 0))""")
    op.execute("""ALTER TABLE ai_previews ADD FOREIGN KEY (owner_id,parent_id)
                  REFERENCES ai_operations(owner_id,id)""")
    op.execute("""CREATE UNIQUE INDEX ai_single_inflight ON ai_operations(owner_id)
                  WHERE dispatched_at IS NOT NULL AND closed_at IS NULL""")
    op.execute("CREATE INDEX ai_budget_day ON ai_operations(owner_id,settled_at)")
    op.execute("CREATE INDEX ai_run ON ai_operations(owner_id,investigation_id)")
    op.execute("CREATE INDEX ai_queue ON ai_operations(status,lease_until) WHERE closed_at IS NULL")
    op.execute("CREATE INDEX ai_thread_items ON ai_operations(thread_id,created_at)")
    op.execute("CREATE INDEX ai_context ON ai_previews(parent_id) WHERE parent_id IS NOT NULL")
    op.execute("""CREATE TABLE ai_events (
        operation_id uuid NOT NULL REFERENCES ai_operations(id),
        sequence integer NOT NULL CHECK (sequence > 0),
        type text NOT NULL CHECK (type IN ('queued','leased','running','completed','failed','expired',
            'uncertain','reconciled','paused','canceled','reviewed','promoted','settled','deleted')),
        created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
        PRIMARY KEY (operation_id,sequence))""")
    # Inert imports never enter the job, approval or spending tables.
    op.execute("""CREATE TABLE ai_restored_history (
        case_id uuid PRIMARY KEY REFERENCES cases(id),
        owner_id uuid NOT NULL REFERENCES principals(id),
        history jsonb NOT NULL CHECK (jsonb_typeof(history)='object'))""")
    op.execute("""CREATE TABLE ai_restored_ids (
        id uuid PRIMARY KEY, case_id uuid NOT NULL REFERENCES ai_restored_history(case_id))""")


def downgrade():
    raise RuntimeError("Preserve AI history and unresolved spend. In-place downgrade is unavailable.")
