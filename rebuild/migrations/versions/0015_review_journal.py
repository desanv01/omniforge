"""Case-owned review records, scoped location grants and one-use approvals."""
from alembic import op

revision = "0015_review_journal"
down_revision = "0014_case_review"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("""CREATE TABLE review_records (
        case_id uuid NOT NULL REFERENCES cases(id), owner_id uuid NOT NULL REFERENCES principals(id),
        id uuid NOT NULL, seq integer NOT NULL CHECK (seq > 0),
        kind varchar(32) NOT NULL, at timestamptz NOT NULL DEFAULT clock_timestamp(),
        data jsonb NOT NULL CHECK (jsonb_typeof(data)='object'),
        archived boolean NOT NULL DEFAULT false, digest char(64) NOT NULL,
        PRIMARY KEY (case_id,id), UNIQUE (case_id,seq))""")
    op.execute("CREATE INDEX review_by_kind ON review_records(case_id,kind,seq,id)")
    op.execute("""CREATE TABLE review_locations (
        case_id uuid NOT NULL, record_id uuid NOT NULL, owner_id uuid NOT NULL REFERENCES principals(id),
        PRIMARY KEY (case_id,record_id,owner_id),
        FOREIGN KEY (case_id,record_id) REFERENCES review_records(case_id,id) ON DELETE CASCADE)""")
    op.execute("""CREATE FUNCTION invalidate_review_access() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP <> 'INSERT' THEN
                UPDATE case_grants SET review_epoch=gen_random_uuid()
                WHERE case_id=OLD.case_id AND principal_id=OLD.owner_id;
            END IF;
            RETURN NULL;
        END
    $$""")
    op.execute("""CREATE TRIGGER review_grant_loss AFTER DELETE OR UPDATE ON review_locations
                  FOR EACH ROW EXECUTE FUNCTION invalidate_review_access()""")
    op.execute("""CREATE TABLE review_actions (
        case_id uuid NOT NULL REFERENCES cases(id), owner_id uuid NOT NULL REFERENCES principals(id),
        id uuid NOT NULL, seq bigint GENERATED ALWAYS AS IDENTITY,
        action varchar(32) NOT NULL, status varchar(32) NOT NULL,
        at timestamptz NOT NULL DEFAULT clock_timestamp(), deadline timestamptz,
        key_hash char(64) NOT NULL, request_hash char(64) NOT NULL,
        grant_id uuid NOT NULL, binding char(64) NOT NULL, token char(64),
        base_version bigint NOT NULL, result jsonb NOT NULL DEFAULT '{}',
        PRIMARY KEY(case_id,id), UNIQUE(case_id,owner_id,key_hash))""")
    op.execute("CREATE INDEX review_action_order ON review_actions(case_id,seq DESC,id)")
    op.execute("""CREATE TABLE review_versions (
        case_id uuid PRIMARY KEY REFERENCES cases(id), version bigint NOT NULL CHECK(version >= 0))""")


def downgrade():
    raise RuntimeError("Use a separate earlier profile")
