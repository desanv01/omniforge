"""Allocate a fresh synthetic normal-import database and private app configuration."""

from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time

import psycopg
from psycopg import sql
from sqlalchemy.engine import URL

from services.api.errors import Problem
from services.api.import_activation import private_directory, storage_paths


JOB = "postgres-application-import"
ADMIN = "omniforge_import_app_ci_admin"
DATABASE = "omniforge_rebuild_import_app_ci"
OWNER = "omniforge_import_app_ci_owner"
PORT = 5432


@dataclass(frozen=True)
class Runner:
    temporary: Path
    service: str
    network: str
    admin_password: str = field(repr=False)


@dataclass(frozen=True)
class Allocation:
    root: Path
    config: Path
    migration_config: Path
    cluster: str
    role_password: str = field(repr=False)


def validate_runner(env, cwd, *, platform, command):
    if (
        platform != "linux" or env.get("GITHUB_ACTIONS") != "true"
        or env.get("GITHUB_JOB") != JOB
        or env.get("GITHUB_EVENT_NAME") not in ("pull_request", "push")
        or any(key.upper().startswith("PG") for key in env)
    ):
        raise ValueError("Unexpected synthetic import job environment")
    temporary, checkout = (Path(env[key]) for key in ("RUNNER_TEMP", "GITHUB_WORKSPACE"))
    if (
        any(path.resolve(strict=True) != path or not path.is_dir()
            for path in (temporary, checkout))
        or temporary.is_relative_to(checkout) or checkout.is_relative_to(temporary)
        or cwd != checkout / "rebuild"
    ):
        raise ValueError("Unexpected synthetic import runner paths")
    service = env["OMNIFORGE_IMPORT_APP_SERVICE_ID"]
    network = env["OMNIFORGE_IMPORT_APP_NETWORK"]
    password = env["OMNIFORGE_IMPORT_APP_ADMIN_PASSWORD"]
    if (not re.fullmatch(r"[0-9a-f]{64}", service)
            or not re.fullmatch(r"[a-zA-Z0-9_.-]{1,128}", network)
            or not 16 <= len(password) <= 128):
        raise ValueError("Missing disposable service credentials or identity")
    exposed = command(["docker", "port", service, "5432/tcp"], text=True, timeout=5)
    if exposed.splitlines() != [f"127.0.0.1:{PORT}"]:
        raise ValueError("Disposable service must publish only loopback")
    verify_network(service, network, command=command)
    return Runner(temporary, service, network, password)


def verify_network(service, network, *, command):
    observed = command(
        ["docker", "inspect", "--format", "{{json .NetworkSettings.Networks}}", service],
        text=True, timeout=5,
    )
    attached = json.loads(observed)
    if type(attached) is not dict or set(attached) != {network}:
        raise ValueError("Unexpected disposable service network")


def connect(database, user, password, *, autocommit=False):
    return psycopg.connect(
        host="127.0.0.1", port=PORT, dbname=database, user=user, password=password,
        connect_timeout=3, autocommit=autocommit,
        options="-c statement_timeout=5000 -c lock_timeout=5000",
    )


def cluster_id(connection):
    cluster = connection.execute(
        "SELECT system_identifier::text FROM pg_catalog.pg_control_system()"
    ).fetchone()[0]
    if not re.fullmatch(r"[1-9][0-9]{0,19}", cluster):
        raise ValueError("Invalid disposable cluster identity")
    return cluster


def provision_database(runner, role_password):
    with connect("postgres", ADMIN, runner.admin_password, autocommit=True) as admin:
        identity = admin.execute(
            "SELECT current_database(), current_user, session_user, "
            "EXISTS(SELECT FROM pg_catalog.pg_roles WHERE rolname = current_user AND rolsuper)"
        ).fetchone()
        if identity != ("postgres", ADMIN, ADMIN, True):
            raise ValueError("Unexpected disposable bootstrap role")
        cluster = cluster_id(admin)
        existing = admin.execute(
            "SELECT EXISTS(SELECT FROM pg_catalog.pg_roles WHERE rolname = %s), "
            "EXISTS(SELECT FROM pg_catalog.pg_database WHERE datname = %s)",
            (OWNER, DATABASE),
        ).fetchone()
        if existing != (False, False):
            raise ValueError("Disposable application database or owner already exists")
        admin.execute(sql.SQL(
            "CREATE ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE "
            "NOREPLICATION NOBYPASSRLS PASSWORD {}"
        ).format(sql.Identifier(OWNER), sql.Literal(role_password)))
        admin.execute(sql.SQL("CREATE DATABASE {} OWNER {}").format(
            sql.Identifier(DATABASE), sql.Identifier(OWNER)))

    with connect(DATABASE, ADMIN, runner.admin_password) as admin:
        if cluster_id(admin) != cluster:
            raise ValueError("Disposable cluster changed during allocation")
        admin.execute(sql.SQL(
            "GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO {}"
        ).format(sql.Identifier(OWNER)))

    with connect(DATABASE, OWNER, role_password) as owner:
        identity = owner.execute("""
            SELECT current_database(), current_user, session_user, current_schema(),
                (SELECT pg_catalog.pg_get_userbyid(datdba)
                 FROM pg_catalog.pg_database WHERE datname = current_database()),
                (SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname = 'public'),
                rolcanlogin, rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls
            FROM pg_catalog.pg_roles WHERE rolname = current_user
        """).fetchone()
        if identity != (DATABASE, OWNER, OWNER, "public", OWNER, 0,
                        True, False, False, False, False, False) or cluster_id(owner) != cluster:
            raise ValueError("Unexpected disposable application identity or privileges")
    return cluster


def storage_diagnostic(error):
    """Report the failing check without logging paths, options or device IDs."""
    result = {"check": "controller"}
    trace = error.__traceback__
    while trace is not None:
        frame = trace.tb_frame
        name = frame.f_code.co_name
        if frame.f_globals.get("__name__") == "services.api.import_activation" and name in {
            "private_directory", "mount_metadata", "parse_mounts", "descriptor_mount",
            "storage_paths", "kernel_device", "open_flags", "platform",
        }:
            result.update(check=name, source_line=trace.tb_lineno)
            if name == "descriptor_mount":
                mount = frame.f_locals.get("mount")
                if mount is not None:
                    options = mount["options"]
                    kind = mount["type"]
                    result.update(
                        filesystem=kind if kind in {"ext4", "xfs", "overlay", "tmpfs", "btrfs"} else "other",
                        whole_mount=mount["root"] == "/",
                        block_source=mount["source"].startswith("/dev/"),
                        writable="rw" in options and "ro" not in options,
                        unsafe_options=bool(frame.f_locals.get("forbidden", set()) & options),
                        unique_whole_mount=sum(
                            item["device"] == mount["device"] and item["root"] == "/"
                            for item in frame.f_locals["records"]
                        ) == 1,
                    )
        trace = trace.tb_next
    return result


def storage_parent_identity(path, checkout):
    if (path.resolve(strict=True) != path or path.is_symlink() or not path.is_dir()
            or checkout.resolve(strict=True) != checkout or not checkout.is_dir()
            or path.is_relative_to(checkout) or checkout.is_relative_to(path)):
        raise ValueError("Unexpected synthetic storage parent identity")
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(descriptor)
        current = path.stat()
        with Path(f"/proc/self/fdinfo/{descriptor}").open("rb") as source:
            raw = source.read(4097)
        identifiers = re.findall(rb"^mnt_id:\s*([0-9]+)\s*$", raw, re.M)
        if (not stat.S_ISDIR(info.st_mode) or (info.st_dev, info.st_ino) != (current.st_dev, current.st_ino)
                or Path(os.readlink(f"/proc/self/fd/{descriptor}")) != path
                or len(raw) > 4096 or len(identifiers) != 1):
            raise ValueError("Unexpected synthetic storage parent identity")
        return int(identifiers[0]), info.st_dev
    finally:
        os.close(descriptor)


def qualify_storage(temporary, candidate):
    root = Path(tempfile.mkdtemp(prefix="omniforge-app-import-", dir=temporary))
    artifacts = root / "artifacts"
    artifacts.mkdir(mode=0o700)
    paths = (artifacts / "staging", artifacts / "blobs")
    for path in paths:
        path.mkdir(mode=0o700)
    try:
        for path in (root, artifacts, *paths):
            private_directory(path)
        storage_paths(artifacts, paths)
    except (OSError, Problem, ValueError) as error:
        emit("storage_qualification", candidate=candidate, status="unsupported", **storage_diagnostic(error))
        raise
    emit("storage_qualification", candidate=candidate, status="qualified", profile="primary-local-ext4-or-xfs")
    return root, artifacts


def select_storage(runner, checkout):
    try:
        default_identity = storage_parent_identity(runner.temporary, checkout)
    except (OSError, ValueError):
        emit("storage_qualification", candidate="runner_temp", status="unsupported", check="parent_identity")
        raise
    try:
        return qualify_storage(runner.temporary, "runner_temp")
    except Problem as error:
        diagnostic = storage_diagnostic(error)
        # Only a known production durability refusal permits another candidate.
        # Ownership, canonical identity, IO and unexpected failures remain fatal.
        if (error.status != 503 or error.code != "import_application_unavailable"
                or error.category != "storage" or diagnostic.get("check") not in {"descriptor_mount", "kernel_device"}):
            raise
    alternate = Path("/tmp")
    try:
        if storage_parent_identity(runner.temporary, checkout) != default_identity:
            raise ValueError("Unexpected synthetic storage parent identity")
        alternate_identity = storage_parent_identity(alternate, checkout)
    except (OSError, ValueError):
        emit("storage_qualification", candidate="alternate_tmp", status="unsupported", check="parent_identity")
        raise
    if alternate_identity[0] == default_identity[0] or alternate_identity[1] == default_identity[1]:
        emit("storage_qualification", candidate="alternate_tmp", status="unsupported", check="distinct_mount_device")
        raise ValueError("No qualified synthetic storage parent")
    return qualify_storage(alternate, "alternate_tmp")


def prepare(runner):
    root, artifacts = select_storage(runner, Path(os.environ["GITHUB_WORKSPACE"]))
    config = root / "application.json"
    password = secrets.token_urlsafe(36)
    cluster = provision_database(runner, password)
    url = URL.create("postgresql+psycopg", username=OWNER, password=password,
                     host="127.0.0.1", port=PORT, database=DATABASE)
    shared = {"database_url": url.render_as_string(hide_password=False),
              "artifact_root": str(artifacts)}
    migration_config = root / "migration.json"
    write_private_json(migration_config, shared)
    write_private_json(config, {
        **shared,
        "imports": {"profile": "local-managed-v1",
                    "manifest": str(artifacts / "import-application.json")},
    })
    return Allocation(root, config, migration_config, cluster, password)


def write_private_json(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(data, handle)


def application_environment(env, config):
    # The disposable runner authorizes allocation. The application sees normal settings.
    return {
        "PATH": env.get("PATH", os.defpath),
        "PYTHONPATH": ".",
        "PYTHONUTF8": "1",
        "OMNIFORGE_CONFIG": str(config),
    }


def proof_environment(env, allocation):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    if not 1024 <= port <= 65535:
        raise ValueError("Unexpected ephemeral loopback port")
    return {
        **application_environment(env, allocation.config),
        "OMNIFORGE_APP_PROOF_RELEASE": "managed-import-a-v1",
        "OMNIFORGE_APP_PROOF_RECEIPT": str(allocation.root / "proof"),
        "OMNIFORGE_APP_PROOF_PORT": str(port),
    }


def emit(event, **fields):
    print(json.dumps({"event": event, **fields}), flush=True)


def signal_group(pid, signal_number):
    try:
        os.killpg(pid, signal_number)
    except ProcessLookupError:
        return False
    return True


def group_absent(pid):
    deadline = time.monotonic() + 2
    while time.monotonic() < deadline and signal_group(pid, 0):
        time.sleep(.05)
    return not signal_group(pid, 0)


def run_module(args, env, *, limit):
    child = subprocess.Popen([sys.executable, "-B", "-m", *args],
                             env=env, start_new_session=True)
    try:
        status = child.wait(timeout=limit)
    except BaseException:
        signal_group(child.pid, signal.SIGKILL)
        try:
            child.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
        emit("forced_termination", module=args[0], pid=child.pid,
             root_exit=child.returncode, group_absent=group_absent(child.pid),
             settlement="unconfirmed")
        raise
    if signal_group(child.pid, signal.SIGKILL):
        emit("forced_termination", module=args[0], pid=child.pid,
             root_exit=status, group_absent=group_absent(child.pid), settlement="unconfirmed")
        raise RuntimeError("Proof descendants remained after root exit")
    emit("module_exit", module=args[0], pid=child.pid, exit_code=status, group_absent=True)
    return status


def observe_database(allocation):
    with connect(DATABASE, OWNER, allocation.role_password) as owner:
        same_cluster = cluster_id(owner) == allocation.cluster
        remaining = owner.execute("""
            SELECT count(*) FROM pg_catalog.pg_stat_activity WHERE datname = current_database()
                AND usename = current_user AND pid <> pg_backend_pid()
        """).fetchone()[0]
    emit("owner_sessions", cluster_matches=same_cluster, remaining=remaining)
    if not same_cluster or remaining:
        raise RuntimeError("Normal proof cluster or role sessions did not settle")


def observe_service(runner):
    status = subprocess.check_output(
        ["docker", "inspect", "--format",
         "{{.State.Status}}{{range .Mounts}} {{.Type}}:{{.Name}}{{end}}", runner.service],
        text=True, timeout=5,
    ).strip()
    verify_network(runner.service, runner.network, command=subprocess.check_output)
    emit("service_before_actions_cleanup", id=runner.service, network=runner.network,
         state_and_mounts=status)


def observe_after_proof(runner, allocation):
    complete = True
    for observer, argument in ((observe_database, allocation), (observe_service, runner)):
        try:
            observer(argument)
        except Exception as error:
            emit("observation_failed", stage=observer.__name__, error=type(error).__name__)
            complete = False
    return complete


def main():
    status = 1
    try:
        runner = validate_runner(os.environ, Path.cwd(), platform=sys.platform,
                                 command=subprocess.check_output)
        allocation = prepare(runner)
        emit("allocated", service=runner.service, network=runner.network, cluster=allocation.cluster,
             root=allocation.root.name, role=OWNER, database=DATABASE, superuser=False)
        try:
            status = run_module(["infra.core.migrate", "--target", "0009_provider_diagnostics"],
                                application_environment(os.environ, allocation.migration_config),
                                limit=60)
            if status == 0:
                status = 1
                status = run_module(["tests.integration.core.import_application"],
                                    proof_environment(os.environ, allocation),
                                    limit=300)
        finally:
            if not observe_after_proof(runner, allocation) and status == 0:
                status = 1
    except Exception as error:
        emit("controller_failed", error=type(error).__name__)
        return 1
    return status


if __name__ == "__main__":
    raise SystemExit(main())
