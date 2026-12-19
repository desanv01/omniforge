"""Opt-in local cases. Author labels carry provenance only."""
from alembic import op

revision = "0011_case_notes"
down_revision = "0010_owner_oidc_binding"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("""CREATE TABLE case_notes (
        id uuid PRIMARY KEY, case_id uuid NOT NULL REFERENCES cases(id),
        case_revision integer NOT NULL CHECK (case_revision > 0),
        author text NOT NULL CHECK (length(author) BETWEEN 1 AND 200),
        association_id uuid NOT NULL REFERENCES artifact_associations(id),
        association_revision integer NOT NULL CHECK (association_revision > 0),
        sha256 text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
        start_byte integer NOT NULL CHECK (start_byte >= 0),
        end_byte integer NOT NULL CHECK (end_byte > start_byte AND end_byte - start_byte <= 1048576),
        passage_sha256 text NOT NULL CHECK (passage_sha256 ~ '^[0-9a-f]{64}$'),
        text text NOT NULL CHECK (length(text) BETWEEN 1 AND 4000),
        created_at timestamptz NOT NULL DEFAULT now(),
        status text NOT NULL DEFAULT 'unverified' CHECK (status = 'unverified'),
        UNIQUE(case_id, case_revision))""")
    # One destination-wide slot. Once confirmed a pending package can only be
    # resumed by the same principal with the same bytes, including after restart.
    op.execute("""CREATE TABLE case_restore (
        singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
        principal_id uuid NOT NULL REFERENCES principals(id),
        sha256 text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
        case_id uuid NOT NULL,
        state text NOT NULL CHECK (state IN ('reviewed','pending','committed')),
        reviewed_at timestamptz NOT NULL DEFAULT now())""")


def downgrade():
    raise RuntimeError("Destructive downgrade is not provided. Preserve cases and notes.")
