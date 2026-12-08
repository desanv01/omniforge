"""Run the synthetic paired database and artifact restore proof in postgres-core CI."""
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
from uuid import uuid4

from sqlalchemy import text
from sqlalchemy.engine import make_url

from infra.backup.write_bundle import write_bundle
from packages.contracts.backup import manifest
from packages.contracts.evidence.models import Provenance
from services.api.db import MIGRATION, engine_for
from services.api.settings import Settings


IMAGE = "postgres@sha256:32ebb7185baf2c9d38f91684417d140c0745aeff5082dfbb62edb330c2af6197"
USER = DATABASE = "omniforge_rebuild"
PORT = 5432
DATABASE_MEMBER = "database"
DOCKER = ("docker", "--host=unix:///var/run/docker.sock")
OBSERVATION_FLAG = "--observe-preservation"
MAX_OBSERVATION_OUTPUT = 640


class ProofError(RuntimeError):
    pass


def require(condition, stage):
    if not condition:
        raise ProofError(stage)


def run_command(args, stage, *, stdin=None, stdout=subprocess.PIPE, env=None):
    try:
        result = subprocess.run(
            args, check=False, stdin=stdin if stdin is not None else subprocess.DEVNULL,
            stdout=stdout, stderr=subprocess.DEVNULL, env=env, timeout=35,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise ProofError(stage) from None
    require(result.returncode == 0, stage)
    return result.stdout


def ci_environment(*, observe_preservation=False):
    require(type(observe_preservation) is bool and bool(sys.argv)
            and sys.argv[1:] == ([OBSERVATION_FLAG] if observe_preservation else [])
            and sys.platform == "linux"
            and os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("GITHUB_JOB") == "postgres-core", "environment")
    require(not any(key.startswith("PG") for key in os.environ)
            and not os.environ.get("DOCKER_CONTEXT"), "connection_overrides")
    temporary = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    checkout = Path(os.environ["GITHUB_WORKSPACE"]).resolve(strict=True)
    require(not temporary.is_relative_to(checkout), "temporary_root")
    root = Path(os.environ["OMNIFORGE_CI_ROOT"])
    config = Path(os.environ["OMNIFORGE_CONFIG"])
    require(root == root.resolve(strict=True) and root.parent == temporary
            and root.name.startswith("omniforge-core-ci-")
            and config == config.resolve(strict=True) == root / "config.json", "config_path")
    require(set(json.loads(config.read_text(encoding="utf-8"))) ==
            {"database_url", "artifact_root"}, "config_shape")
    settings = Settings.from_env()
    require(settings is not None and settings.artifact_root == root / "artifacts", "config_root")
    url = make_url(settings.database_url)
    require((url.drivername, url.host, url.port, url.username, url.database) ==
            ("postgresql+psycopg", "127.0.0.1", PORT, USER, DATABASE)
            and url.password == "ephemeral-ci-only" and not url.query, "config_connection")
    container = os.environ.get("OMNIFORGE_BACKUP_POSTGRES", "")
    require(re.fullmatch(r"[0-9a-f]{64}", container) is not None, "container_selector")
    state = run_command(
        [*DOCKER, "inspect", "--format", "{{.State.Running}} {{.Config.Image}}", container],
        "container_identity",
    )
    require(state.strip() == ("true " + IMAGE).encode("ascii"), "container_identity")
    return root, settings, url, container


def postgres(container, tool, database, stage, *options, stdin=None, stdout=subprocess.PIPE):
    return run_command(
        [*DOCKER, "exec", "-i", "--user", "postgres",
         "--env", "PGOPTIONS=-c statement_timeout=18000 -c lock_timeout=5000",
         container, "timeout", "-k", "3", "24", tool,
         "--host=/var/run/postgresql", f"--username={USER}", f"--dbname={database}",
         "--no-password", *options],
        stage, stdin=stdin, stdout=stdout,
    )


def sql(container, database, statement, stage):
    return postgres(container, "psql", database, stage, "-XAtq", "-v", "ON_ERROR_STOP=1",
                    "-c", statement)


def socket_identity(container, database, cluster_id):
    result = sql(container, database, """SELECT json_build_object(
        'database_name', current_database(), 'role', current_user, 'session_role', session_user,
        'database_oid', (SELECT oid::bigint FROM pg_database WHERE datname=current_database()),
        'system_identifier', (SELECT system_identifier::text FROM pg_control_system()))""", "socket_identity")
    identity = json.loads(result)
    require(identity["database_name"] == database and identity["role"] == identity["session_role"] == USER
            and identity["system_identifier"] == cluster_id
            and type(identity["database_oid"]) is int and identity["database_oid"] > 0, "socket_identity")
    return identity


def require_quiescent(container, database):
    # Connect to the migration database, not the member being measured.
    require(re.fullmatch(r"omniforge_rebuild_backup_(src|dst)_[0-9a-f]{16}", database), "database_name")
    statement = ("SELECT count(*) FROM pg_stat_activity "
                 f"WHERE backend_type='client backend' AND datname='{database}'")
    observed = sql(container, DATABASE, statement, "database_quiescence")
    require(observed.strip() == b"0", "database_quiescence")


def prove_same_cluster(settings, container):
    command = "SELECT system_identifier::text FROM pg_control_system()"
    identity = sql(container, DATABASE, command, "container_cluster").strip().decode("ascii")
    require(re.fullmatch(r"[1-9][0-9]{0,19}", identity) is not None, "container_cluster")
    engine = engine_for(settings)
    try:
        base_socket = socket_identity(container, DATABASE, identity)
        with engine.connect() as conn:
            observed = conn.execute(text("""SELECT current_database(), current_user, session_user,
                (SELECT oid::bigint FROM pg_database WHERE datname=current_database()),
                (SELECT system_identifier::text FROM pg_control_system())""")).one()
        require(tuple(observed) == (DATABASE, USER, USER, base_socket["database_oid"], identity)
                and engine.pool.checkedout() == 0, "cluster_mismatch")
    finally:
        engine.dispose()
    return identity


def prepare_root(workspace, name):
    root = workspace / name
    root.mkdir(mode=0o700)
    for entry in ("staging", "blobs"):
        (root / entry).mkdir(mode=0o700)
    return root


def migrate_source(settings, workspace):
    config = workspace / "source.json"
    descriptor = os.open(config, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as output:
        json.dump({"database_url": settings.database_url,
                   "artifact_root": str(settings.artifact_root)}, output)
    environment = {key: value for key, value in os.environ.items() if not key.startswith("PG")}
    environment["OMNIFORGE_CONFIG"] = str(config)
    run_command([sys.executable, "-B", "-m", "infra.core.migrate", "--target", MIGRATION],
                "source_migration", env=environment)


def pinned_resource(fixture, engine, settings, expected):
    with engine.connect() as conn:
        observed = dict(conn.execute(text(fixture.IDENTITY_SQL)).mappings().one())
        session_role = conn.execute(text("SELECT session_user")).scalar_one()
    require(all(observed[key] == value for key, value in expected.items() if key != "session_role")
            and session_role == expected["session_role"] and observed["server_port"] == PORT
            and engine.pool.checkedout() == 0, "database_binding")
    root = settings.artifact_root
    info = root.stat()
    return fixture.Resource(engine, fixture.DatabaseIdentity(**observed), PORT,
                            fixture.OwnedRoot(root, info.st_dev, info.st_ino))


def bounded_file(path):
    with path.open("rb") as source:
        result = source.read(manifest.MAX_MEMBER_BYTES + 1)
    require(0 < len(result) <= manifest.MAX_MEMBER_BYTES, "member_size")
    return result


@dataclass(frozen=True)
class _VerifiedReplay:
    members: dict[str, bytes]
    declaration: manifest.BackupManifest
    wire: bytes


def replay_bundle(fixture, resources, dump, run, *, retain_verified=False):
    provenance = Provenance(source_system="omniforge", source_entity="synthetic-backup-drill",
                            source_id=run, source_schema_version=MIGRATION,
                            migration_version="quiescent-ci-v1")
    members = tuple(
        manifest.BackupMember(name, role, source, len(data), hashlib.sha256(data).hexdigest())
        for name, role, source, data in ((DATABASE_MEMBER, "database_dump", "postgresql", dump), *resources)
    )
    declaration = manifest.build_manifest(backup_id=run, snapshot_id=run, provenance=provenance,
                                          members=members)
    streams = tuple(
        manifest.SuppliedStream(name, tuple(data[offset:offset + manifest.MAX_CHUNK_BYTES]
                                          for offset in range(0, len(data), manifest.MAX_CHUNK_BYTES)))
        for name, data in ((DATABASE_MEMBER, dump), *((name, data) for name, _, _, data in resources))
    )
    sink = BytesIO()
    written = write_bundle(declaration, streams, sink)
    wire = sink.getvalue()
    receipt = fixture.verify_supplied_bundle(BytesIO(wire), declaration.manifest_sha256)
    require(receipt == written.metadata() and receipt["verified_members"] == 3
            and receipt["verified_bytes"] == sum(member.bytes for member in members), "bundle_receipt")
    require(wire, "bundle_wire")
    corrupted = wire[:-1] + bytes((wire[-1] ^ 1,))
    try:
        fixture.verify_supplied_bundle(BytesIO(corrupted), declaration.manifest_sha256)
    except manifest.BackupIntegrityError as error:
        require(error.code == "digest_mismatch", "corrupt_bundle_status")
    else:
        raise ProofError("corrupt_bundle_accepted")
    offset = wire.find(b"\n") + 1
    require(offset > 0, "bundle_header")
    replayed = {}
    for member in declaration.members:
        data = wire[offset:offset + member.bytes]
        require(len(data) == member.bytes and hashlib.sha256(data).hexdigest() == member.sha256,
                "bundle_member")
        replayed[member.member_id] = data
        offset += member.bytes
    require(offset == len(wire), "bundle_eof")
    if retain_verified:
        return _VerifiedReplay(replayed, declaration, wire)
    return replayed


@contextmanager
def _complete_checks(checks):
    def complete(primary=None):
        first = primary
        for check, note in checks:
            try:
                check()
            except BaseException as failure:
                if first is None:
                    first = failure
                else:
                    BaseException.add_note(first, note)
        if primary is None and first is not None:
            raise first

    try:
        yield
    except BaseException as primary:
        complete(primary)
        raise
    else:
        complete()


@contextmanager
def _settle_pair(container, names, *, observe_preservation):
    if observe_preservation:
        checks = tuple(
            (lambda name=name: require_quiescent(container, name),
             "Synthetic backup/restore final quiescence could not be verified")
            for name in names
        )
        with _complete_checks(checks):
            yield
    else:
        yield
        for name in names:
            require_quiescent(container, name)


@contextmanager
def _dispose_engine(engine, *, observe_preservation):
    if observe_preservation:
        with _complete_checks(((engine.dispose, "Synthetic backup/restore engine disposal failed"),)):
            yield
    else:
        try:
            yield
        finally:
            engine.dispose()


@contextmanager
def _workspace(root, *, observe_preservation):
    owner = TemporaryDirectory(prefix="restore-proof-", dir=root)
    if observe_preservation:
        with _complete_checks(((owner.cleanup, "Synthetic backup/restore workspace cleanup failed"),)):
            yield owner.name
    else:
        with owner as private:
            yield private


def prove(root, url, container, cluster_id, *, observe_preservation=False):
    """Run the existing owner proof, with opt-in paired preservation evidence."""
    import resource
    from tests.integration.operations import backup_restore_fixture as fixture

    require(type(observe_preservation) is bool, "observation_mode")
    if observe_preservation:
        from infra.backup import restore_preservation as preservation
        from tests.integration.core import restore_preservation_observation as observation

    soft, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
    budget = manifest.MAX_MEMBER_BYTES + 1
    resource.setrlimit(resource.RLIMIT_FSIZE, (
        budget if soft == resource.RLIM_INFINITY else min(soft, budget), hard,
    ))
    fixture_id = uuid4()
    run = fixture_id.hex[:16]
    names = (f"omniforge_rebuild_backup_src_{run}", f"omniforge_rebuild_backup_dst_{run}")
    for name in names:
        sql(container, DATABASE, f'CREATE DATABASE "{name}" TEMPLATE template0', "allocate_database")
    source_identity, target_identity = (socket_identity(container, name, cluster_id) for name in names)
    require(source_identity["database_oid"] != target_identity["database_oid"], "database_separation")
    with (
        _workspace(root, observe_preservation=observe_preservation) as private,
        _settle_pair(container, names, observe_preservation=observe_preservation),
    ):
        workspace = Path(private)
        source_settings, target_settings = (
            Settings(url.set(database=name).render_as_string(hide_password=False),
                     prepare_root(workspace, side))
            for name, side in zip(names, ("source", "target"))
        )
        source_engine = engine_for(source_settings)
        with _dispose_engine(source_engine, observe_preservation=observe_preservation):
            target_engine = engine_for(target_settings)
            with _dispose_engine(target_engine, observe_preservation=observe_preservation):
                source = pinned_resource(fixture, source_engine, source_settings, source_identity)
                target = pinned_resource(fixture, target_engine, target_settings, target_identity)
                migrate_source(source_settings, workspace)
                plan = fixture.make_plan(fixture_id)
                baseline = fixture.seed_source(source, target, plan)
                with target_engine.connect() as conn:
                    empty = conn.execute(text("SELECT count(*) FROM pg_tables WHERE schemaname='public'")).scalar_one()
                require(empty == 0, "target_not_empty")
                if observe_preservation:
                    source_pin, target_pin = observation._identity(source), observation._identity(target)
                    before = observation.capture_source_observation(
                        source, target, fixture_id=fixture_id, snapshot_id=run,
                    )
                    before_sha = preservation.observation_sha256(before)
                dump_path = workspace / "archive.dump"
                require(socket_identity(container, names[0], cluster_id) == source_identity, "source_changed")
                source_engine.dispose()
                require_quiescent(container, names[0])
                with dump_path.open("xb") as dump_file:
                    postgres(container, "pg_dump", names[0], "dump", "--format=custom", "--no-owner",
                             "--no-privileges", "--lock-wait-timeout=5s", stdout=dump_file)
                dump = bounded_file(dump_path)
                require(dump.startswith(b"PGDMP"), "dump_format")
                artifacts = []
                for _, association_id, source_id, expected in plan.artifacts:
                    member_id = str(association_id)
                    digest = hashlib.sha256(expected).hexdigest()
                    data = bounded_file(source.root.path / "blobs" / digest)
                    require(data == expected, "source_blob")
                    artifacts.append((member_id, "artifact", str(source_id), data))
                if observe_preservation:
                    replay = replay_bundle(fixture, tuple(artifacts), dump, run, retain_verified=True)
                    recovered = replay.members
                    authorization = preservation.AuthorizedBackup(
                        1, source_pin, target_pin, replay.declaration.backup_id, run,
                        replay.declaration.manifest_sha256, hashlib.sha256(replay.wire).hexdigest(),
                        before_sha,
                    )
                else:
                    recovered = replay_bundle(fixture, tuple(artifacts), dump, run)
                restored_dump = workspace / "received.dump"
                with restored_dump.open("xb") as output:
                    output.write(recovered[DATABASE_MEMBER])
                require(socket_identity(container, names[1], cluster_id) == target_identity, "target_changed")
                pinned_resource(fixture, target_engine, target_settings, target_identity)
                target_engine.dispose()
                require_quiescent(container, names[1])
                with restored_dump.open("rb") as incoming:
                    postgres(container, "pg_restore", names[1], "restore", "--single-transaction",
                             "--no-owner", "--no-privileges", stdin=incoming, stdout=subprocess.DEVNULL)
                for member_id, _, _, expected in artifacts:
                    data = recovered[member_id]
                    digest = hashlib.sha256(expected).hexdigest()
                    with (target.root.path / "blobs" / digest).open("xb") as output:
                        output.write(data)
                restored = fixture.observe(target, plan)
                comparison = fixture.compare_observations(plan, baseline, restored)
                fixture.negative_reader_checks(target, plan)
                fixture.compare_observations(plan, baseline, fixture.observe(source, plan))
                if observe_preservation:
                    with BytesIO(replay.wire) as bundle_stream:
                        preservation_receipt = observation.prove_restored_observation(
                            source, target, fixture_id=fixture_id, before=before,
                            authorization=authorization, declaration=replay.declaration,
                            bundle_stream=bundle_stream,
                        )
                require(source_engine.pool.checkedout() == target_engine.pool.checkedout() == 0,
                        "connection_settlement")
    if observe_preservation:
        return {"fixture": comparison, "preservation": preservation_receipt}
    return comparison


def main():
    observe_preservation = sys.argv[1:] == [OBSERVATION_FLAG]
    observation_line = None
    try:
        if observe_preservation:
            root, settings, url, container = ci_environment(observe_preservation=True)
        else:
            root, settings, url, container = ci_environment()
        cluster_id = prove_same_cluster(settings, container)
        from tests.integration.operations.backup_restore_fixture import FixtureError
        try:
            if observe_preservation:
                result = prove(root, url, container, cluster_id, observe_preservation=True)
                observation_line = _preservation_output(result)
            else:
                prove(root, url, container, cluster_id)
        except FixtureError as error:
            stage = error.stage if re.fullmatch(r"[a-z_]{1,40}", error.stage) else "unknown"
            raise ProofError("fixture_" + stage) from None
    except ProofError as error:
        if observe_preservation:
            print("Synthetic backup/restore preservation proof refused", file=sys.stderr)
        else:
            print(f"Synthetic backup/restore proof refused at {error.args[0]}", file=sys.stderr)
        return 1
    except Exception:
        print("Synthetic backup/restore proof failed", file=sys.stderr)
        return 1
    print("Synthetic backup/restore proof passed: 1 database, 2 exact artifacts, corrupt bundle refused")
    if observation_line is not None:
        print(observation_line)
    return 0


def _preservation_output(result):
    from infra.backup.restore_preservation import PreservationReceipt
    from tests.integration.operations.backup_restore_fixture import COUNTS

    require(type(result) is dict and result.keys() == {"fixture", "preservation"},
            "preservation_output")
    receipt = result["preservation"]
    require(type(receipt) is PreservationReceipt
            and type(receipt.schema_version) is int and receipt.schema_version == 1
            and type(receipt.verified_associations) is int and receipt.verified_associations == 2,
            "preservation_output")
    expected_counts = tuple(sorted(COUNTS))
    counts = receipt.counts
    require(type(counts) is tuple and len(counts) == len(expected_counts)
            and all(type(pair) is tuple and len(pair) == 2
                    and type(pair[0]) is str and type(pair[1]) is int and pair == expected
                    for pair, expected in zip(counts, expected_counts)), "preservation_output")
    hashes = {
        "manifest_sha256": receipt.manifest_sha256,
        "bundle_sha256": receipt.bundle_sha256,
        "source_observation_sha256": receipt.source_observation_sha256,
        "destination_observation_sha256": receipt.destination_observation_sha256,
    }
    require(all(type(value) is str and len(value) == 64 and manifest.DIGEST.fullmatch(value)
                for value in hashes.values()), "preservation_output")
    line = json.dumps({
        "proof": "synthetic_restore_preservation",
        "schema_version": 1,
        "owner_settlement": "verified",
        "counts": dict(expected_counts),
        "verified_associations": 2,
        **hashes,
    }, sort_keys=True, separators=(",", ":"))
    require(len(line) + 1 <= MAX_OBSERVATION_OUTPUT, "preservation_output")
    return line


if __name__ == "__main__":
    raise SystemExit(main())
