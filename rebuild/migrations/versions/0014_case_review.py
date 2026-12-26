"""Preserve ordered, owner-reviewed links between committed case passages."""
from alembic import op

revision = "0014_case_review"
down_revision = "0013_defense_workspace"
branch_labels = None
depends_on = None


def upgrade():
    # New grants, even with identical privileges, invalidate old selection pins.
    op.execute("ALTER TABLE case_grants ADD COLUMN review_epoch uuid NOT NULL DEFAULT gen_random_uuid()")
    op.execute("""CREATE FUNCTION rotate_review_epoch() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            NEW.review_epoch := gen_random_uuid();
            RETURN NEW;
        END
    $$""")
    op.execute("""CREATE TRIGGER refresh_review_epoch BEFORE INSERT OR UPDATE ON case_grants
                  FOR EACH ROW EXECUTE FUNCTION rotate_review_epoch()""")
    # Bind both references to this case even if the same artifact is shared.
    op.execute("ALTER TABLE artifact_associations ADD CONSTRAINT review_association_case UNIQUE(case_id,id)")
    op.execute("""CREATE TABLE review_links (
        id uuid PRIMARY KEY,
        case_id uuid NOT NULL REFERENCES cases(id),
        owner_id uuid NOT NULL REFERENCES principals(id),
        case_revision integer NOT NULL CHECK (case_revision > 0),
        created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
        key_hash char(64) NOT NULL,
        request_hash char(64) NOT NULL,
        page_id uuid NOT NULL,
        member_id uuid NOT NULL,
        body jsonb NOT NULL CHECK (jsonb_typeof(body) = 'object' AND octet_length(body::text) <= 16384),
        CHECK (page_id <> member_id),
        UNIQUE (case_id, owner_id, key_hash),
        FOREIGN KEY (case_id, page_id) REFERENCES artifact_associations(case_id, id),
        FOREIGN KEY (case_id, member_id) REFERENCES artifact_associations(case_id, id)
    )""")
    op.execute("CREATE INDEX review_links_recent ON review_links(case_id,created_at DESC,id DESC)")


def downgrade():
    raise RuntimeError("Preserve the Review installation and reopen the separate earlier profile")
