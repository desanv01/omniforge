"""Local Workbench documents. Do not resume authority from a backup."""
from alembic import op

revision = "0018_workbench_documents"
down_revision = "0017_workbench_journal"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("""CREATE TABLE workbench_document_generations (
    generation uuid PRIMARY KEY, workspace_id uuid NOT NULL REFERENCES workbench_spaces(id) ON DELETE CASCADE,
    case_id uuid NOT NULL, owner_id uuid NOT NULL, epoch uuid NOT NULL, grant_epoch uuid NOT NULL,
    case_revision integer NOT NULL, active boolean NOT NULL DEFAULT false,
    coverage jsonb NOT NULL, checksum char(64) NOT NULL,
    FOREIGN KEY (owner_id,case_id) REFERENCES case_grants(principal_id,case_id) ON DELETE CASCADE
)""")
    op.execute("""CREATE UNIQUE INDEX workbench_document_current ON workbench_document_generations
    (workspace_id,case_id,owner_id) WHERE active""")
    op.execute("""CREATE TABLE workbench_document_passages (
    generation uuid NOT NULL REFERENCES workbench_document_generations(generation) ON DELETE CASCADE,
    ordinal integer NOT NULL CHECK(ordinal BETWEEN 0 AND 16383),
    association_id uuid NOT NULL, page integer, row_number integer,
    start_text integer NOT NULL CHECK(start_text >= 0), start_byte integer,
    body text NOT NULL CHECK(octet_length(body) BETWEEN 1 AND 1536),
    terms tsvector GENERATED ALWAYS AS (to_tsvector('pg_catalog.simple'::regconfig,body)) STORED,
    PRIMARY KEY(generation, ordinal)
)""")
    op.execute("""CREATE INDEX workbench_document_terms ON workbench_document_passages USING gin (terms)""")
    op.execute("""CREATE TABLE workbench_index_requests (
    case_id uuid NOT NULL REFERENCES cases(id), owner_id uuid NOT NULL REFERENCES principals(id),
    operation_hash char(64) NOT NULL, request_hash char(64) NOT NULL, generation uuid NOT NULL,
    PRIMARY KEY (case_id,owner_id,operation_hash))""")


def downgrade():
    raise RuntimeError("Preserve the Workbench profile and return to the earlier copy")
