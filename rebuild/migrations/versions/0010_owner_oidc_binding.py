"""Segregated single-existing-owner OIDC state; no principal/grant provisioning."""
from alembic import op

revision = "0010_owner_oidc_binding"
down_revision = "0009_provider_diagnostics"
branch_labels = depends_on = None


def upgrade():
    op.execute("""
    CREATE TABLE public.owner_oidc_state (
      singleton smallint PRIMARY KEY DEFAULT 1 CHECK(singleton=1),
      owner_principal_id uuid NOT NULL REFERENCES public.principals(id),
      issuer text COLLATE "C" NOT NULL CHECK(octet_length(issuer) BETWEEN 1 AND 512
        AND issuer LIKE 'https://%' AND issuer !~ '[^!-~]'),
      subject text COLLATE "C" NOT NULL CHECK(octet_length(subject) BETWEEN 1 AND 255 AND subject !~ '[^!-~]'),
      revision integer NOT NULL CHECK(revision>0),
      epoch bigint NOT NULL CHECK(epoch>=0),
      state text NOT NULL CHECK(state IN ('active','revoked')),
      enabled boolean NOT NULL DEFAULT false,
      CHECK(owner_principal_id<>'00000000-0000-0000-0000-000000000000'::uuid),
      CHECK(state<>'revoked' OR NOT enabled)
    );
    CREATE TABLE public.owner_oidc_history (
      revision integer PRIMARY KEY CHECK(revision>0),
      epoch bigint NOT NULL UNIQUE CHECK(epoch>=0),
      owner_principal_id uuid NOT NULL REFERENCES public.principals(id),
      issuer text COLLATE "C" NOT NULL,
      subject text COLLATE "C" NOT NULL,
      state text NOT NULL CHECK(state IN ('active','revoked')),
      enabled boolean NOT NULL,
      recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
    );
    CREATE FUNCTION public.guard_owner_oidc_state() RETURNS trigger LANGUAGE plpgsql
      SET search_path=pg_catalog AS $$
    BEGIN
      IF TG_OP='DELETE' THEN
        RAISE EXCEPTION 'Owner binding history retained' USING ERRCODE='23514';
      ELSIF TG_OP='INSERT' THEN
        IF NEW.revision<>1 OR NEW.epoch<>0 OR NEW.enabled OR NEW.state<>'active' THEN
          RAISE EXCEPTION 'Initial owner binding must be disabled' USING ERRCODE='23514';
        END IF;
      ELSE
        IF OLD.state='revoked' OR NEW.singleton<>OLD.singleton
          OR NEW.owner_principal_id<>OLD.owner_principal_id
          OR NEW.revision::bigint<>OLD.revision::bigint+1 OR NEW.epoch<>OLD.epoch+1 THEN
          RAISE EXCEPTION 'Owner binding transition refused' USING ERRCODE='23514';
        END IF;
      END IF;
      RETURN NEW;
    END $$;
    CREATE FUNCTION public.record_owner_oidc_state() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
      SET search_path=pg_catalog AS $$
    BEGIN
      IF TG_RELID<>'public.owner_oidc_state'::pg_catalog.regclass
        OR TG_TABLE_SCHEMA<>'public' OR TG_TABLE_NAME<>'owner_oidc_state'
        OR TG_WHEN<>'AFTER' OR TG_LEVEL<>'ROW' OR TG_NARGS<>0
        OR TG_OP NOT IN ('INSERT','UPDATE') THEN
        RAISE EXCEPTION 'Owner binding recorder context refused' USING ERRCODE='23514';
      END IF;
      INSERT INTO public.owner_oidc_history(revision,epoch,owner_principal_id,issuer,subject,state,enabled)
        VALUES(NEW.revision,NEW.epoch,NEW.owner_principal_id,NEW.issuer,NEW.subject,NEW.state,NEW.enabled);
      RETURN NEW;
    END $$;
    CREATE FUNCTION public.retain_owner_oidc_history() RETURNS trigger LANGUAGE plpgsql
      SET search_path=pg_catalog AS $$
    BEGIN
      RAISE EXCEPTION 'Owner binding history retained' USING ERRCODE='23514';
    END $$;
    CREATE TRIGGER owner_oidc_transition BEFORE INSERT OR UPDATE OR DELETE ON public.owner_oidc_state
      FOR EACH ROW EXECUTE FUNCTION public.guard_owner_oidc_state();
    CREATE TRIGGER owner_oidc_record AFTER INSERT OR UPDATE ON public.owner_oidc_state
      FOR EACH ROW EXECUTE FUNCTION public.record_owner_oidc_state();
    CREATE TRIGGER owner_oidc_history_retained BEFORE UPDATE OR DELETE ON public.owner_oidc_history
      FOR EACH ROW EXECUTE FUNCTION public.retain_owner_oidc_history();
    REVOKE ALL ON TABLE public.owner_oidc_state,public.owner_oidc_history FROM PUBLIC;
    REVOKE ALL ON FUNCTION public.guard_owner_oidc_state(),public.record_owner_oidc_state(),
      public.retain_owner_oidc_history() FROM PUBLIC;
    -- Objects are owned by the trusted migration role, never the runtime writer.
    -- Refuse inherited default ACL grants instead of silently retaining a second
    -- mutation/definer-call path. Deployment grants come separately, after DDL.
    DO $$ BEGIN
      IF EXISTS (
        SELECT 1 FROM pg_catalog.pg_class c
        CROSS JOIN LATERAL pg_catalog.aclexplode(
          COALESCE(c.relacl,pg_catalog.acldefault('r',c.relowner))) a
        WHERE c.oid IN ('public.owner_oidc_state'::pg_catalog.regclass,
                        'public.owner_oidc_history'::pg_catalog.regclass)
          AND a.grantee<>c.relowner
      ) OR EXISTS (
        SELECT 1 FROM pg_catalog.pg_proc p
        CROSS JOIN LATERAL pg_catalog.aclexplode(
          COALESCE(p.proacl,pg_catalog.acldefault('f',p.proowner))) a
        WHERE p.oid IN ('public.guard_owner_oidc_state()'::pg_catalog.regprocedure,
                        'public.record_owner_oidc_state()'::pg_catalog.regprocedure,
                        'public.retain_owner_oidc_history()'::pg_catalog.regprocedure)
          AND a.grantee<>p.proowner
      ) THEN
        RAISE EXCEPTION 'Owner binding default privileges refused' USING ERRCODE='42501';
      END IF;
    END $$;
    """)


def downgrade():
    raise RuntimeError("Forward only; retain owner binding history")
