"""Run the durable import proof against its fresh GitHub Actions service only."""

import hashlib
from itertools import islice
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import time

import psycopg

from services.api import evidence_import as imports
from services.api.settings import Settings


PASSWORD = "ephemeral-import-ci-only"
PORT = 5432


def validate_runner():
    env = os.environ
    if (
        sys.platform != "linux"
        or env.get("GITHUB_ACTIONS") != "true"
        or env.get("GITHUB_JOB") != imports.JOB
        or env.get("GITHUB_EVENT_NAME") not in ("push", "pull_request")
        or any(name.upper().startswith("PG") for name in env)
    ):
        raise SystemExit("Disposable import proof requires its dedicated Linux CI job")
    temp, checkout = (Path(env[name]) for name in ("RUNNER_TEMP", "GITHUB_WORKSPACE"))
    if (
        any(path.resolve(strict=True) != path for path in (temp, checkout))
        or temp.is_relative_to(checkout)
        or checkout.is_relative_to(temp)
        or Path.cwd() != checkout / "rebuild"
    ):
        raise SystemExit("Unexpected disposable job paths")
    run, attempt = (env[name] for name in ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT"))
    service = env["OMNIFORGE_IMPORT_SERVICE_ID"]
    variant = env["OMNIFORGE_IMPORT_PROOF"]
    if (
        any(not re.fullmatch(r"[1-9][0-9]{0,19}", value) for value in (run, attempt))
        or not re.fullmatch(r"[0-9a-f]{64}", service)
        or variant not in ("functional", "budget")
    ):
        raise SystemExit("Unexpected run, service or proof identity")

    published = subprocess.check_output(
        ["docker", "port", service, "5432/tcp"], text=True, timeout=5
    )
    if published.splitlines() != [f"127.0.0.1:{PORT}"]:
        raise SystemExit("Disposable service is not bound exclusively to loopback")
    return temp, run, attempt, service, variant


def connect():
    return psycopg.connect(
        host="127.0.0.1", port=PORT, dbname=imports.DATABASE,
        user=imports.OWNER, password=PASSWORD, connect_timeout=3,
        options="-c statement_timeout=5000 -c lock_timeout=5000",
    )


def new_cluster_id():
    with connect() as connection:
        identity = connection.execute("""
            SELECT current_database(), current_user, session_user, current_schema(),
                (SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname=current_database()),
                (SELECT system_identifier::text FROM pg_control_system()),
                (SELECT count(*) FROM pg_tables WHERE schemaname='public')
        """).fetchone()
    expected = (imports.DATABASE, imports.OWNER, imports.OWNER, "public", imports.OWNER)
    if identity[:5] != expected or identity[6] != 0 or not re.fullmatch(r"[1-9][0-9]{0,19}", identity[5]):
        raise SystemExit("Disposable cluster ownership, schema or freshness check failed")
    return identity[5]


def prepare(temp, run, attempt, service, cluster):
    root = Path(tempfile.mkdtemp(prefix=imports.ROOT_PREFIX, dir=temp))
    for name in ("staging", "blobs", imports.BUDGET):
        (root / name).mkdir(mode=0o700)
    manifest = root / imports.MANIFEST
    manifest.write_text(json.dumps({
        "version": 1, "purpose": imports.PURPOSE, "job": imports.JOB,
        "run": run, "attempt": attempt, "service": service,
        "database": imports.DATABASE, "owner": imports.OWNER, "root": str(root),
        "cluster": cluster,
    }), encoding="utf-8")
    url = f"postgresql+psycopg://{imports.OWNER}:{PASSWORD}@127.0.0.1:{PORT}/{imports.DATABASE}"
    imports.Activation.load(manifest, Settings(url, root))
    config = root / "config.json"
    fd = os.open(config, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump({"database_url": url, "artifact_root": str(root)}, handle)
    return root, dict(os.environ, OMNIFORGE_CONFIG=str(config),
                      OMNIFORGE_IMPORT_FIXTURE_MANIFEST=str(manifest))


def signal_group(group, signal_number):
    try:
        os.killpg(group, signal_number)
    except ProcessLookupError:
        return False
    return True


def emit(event, **fields):
    print(json.dumps({"event": event, **fields}), flush=True)


def settle_after_kill(group):
    deadline = time.monotonic() + 2
    while time.monotonic() < deadline and signal_group(group, 0):
        time.sleep(0.05)
    return not signal_group(group, 0)


def run_module(args, env, timeout):
    child = subprocess.Popen([sys.executable, "-B", "-m", *args],
                             env=env, start_new_session=True)
    try:
        status = child.wait(timeout=timeout)
    except BaseException:
        signal_group(child.pid, signal.SIGKILL)
        try:
            child.wait(timeout=5)
        except subprocess.TimeoutExpired:
            emit("root_exit_unobserved", module=args[0], pid=child.pid)
        emit("forced_termination", module=args[0], pid=child.pid, exit_code=child.returncode,
             group_absent=settle_after_kill(child.pid), settlement="unconfirmed")
        raise
    if signal_group(child.pid, signal.SIGKILL):
        emit("forced_termination", module=args[0], pid=child.pid, exit_code=status,
             group_absent=settle_after_kill(child.pid), settlement="unconfirmed")
        raise RuntimeError("A proof process remained after the expected exit")
    emit("module_exit", module=args[0], pid=child.pid, exit_code=status, group_absent=True)
    return status


def observe_database(cluster):
    with connect() as connection:
        observed_cluster = connection.execute(
            "SELECT system_identifier::text FROM pg_control_system()"
        ).fetchone()[0]
        remaining = connection.execute("""
            SELECT count(*) FROM pg_stat_activity WHERE datname=current_database()
                AND usename=current_user AND pid<>pg_backend_pid()
        """).fetchone()[0]
        has_receipts = connection.execute("SELECT to_regclass('public.idempotency')").fetchone()[0]
        dispositions = None if has_receipts is None else dict(connection.execute("""
            SELECT status, count(*) FROM idempotency
            WHERE operation LIKE 'import:v1:%' GROUP BY status ORDER BY status
        """).fetchall())
    emit("database_observation", owner_sessions_remaining=remaining, receipt_counts=dispositions,
         cluster_matches=observed_cluster == cluster)
    if observed_cluster != cluster or remaining:
        raise RuntimeError("Disposable proof sessions or cluster identity did not settle")


def observe_files(root):
    count = payload_bytes = 0
    for directory in ("staging", "blobs", imports.BUDGET):
        base = root / directory
        if base.is_symlink() or not base.is_dir():
            raise RuntimeError("Unexpected synthetic artifact directory")
        remaining = 512 - count
        entries = sorted(islice(base.rglob("*"), remaining + 1))
        if len(entries) > remaining:
            raise RuntimeError("Synthetic proof inventory exceeded its entry cap")
        count += len(entries)
        for entry in entries:
            if entry.is_symlink():
                raise RuntimeError("Unexpected synthetic artifact inventory")
            if entry.is_dir():
                continue
            if not entry.is_file():
                raise RuntimeError("Unexpected synthetic artifact type")
            size = entry.stat().st_size
            payload_bytes += size
            if payload_bytes > 288 * imports.MAX_INPUT:
                raise RuntimeError("Synthetic proof inventory exceeded its payload cap")
            with entry.open("rb") as handle:
                digest = hashlib.file_digest(handle, "sha256").hexdigest()
            emit("artifact_observation", path=entry.relative_to(root).as_posix(),
                 size=size, sha256=digest)
    manifest_digest = hashlib.sha256((root / imports.MANIFEST).read_bytes()).hexdigest()
    emit("artifact_inventory", entries=count, payload_bytes=payload_bytes,
         manifest_sha256=manifest_digest)


def observe_service(service):
    state = subprocess.check_output(
        ["docker", "inspect", "--format",
         "{{.State.Status}}{{range .Mounts}} {{.Type}}:{{.Name}}{{end}}", service],
        text=True, timeout=5,
    ).strip()
    emit("service_before_actions_cleanup", id=service, state_and_mounts=state)


def observe_after_proof(root, cluster, service):
    complete = True
    for observer, argument in ((observe_database, cluster), (observe_files, root),
                               (observe_service, service)):
        try:
            observer(argument)
        except Exception as error:
            emit("observation_failed", observer=observer.__name__, error=type(error).__name__)
            complete = False
    return complete


def main():
    temp, run, attempt, service, variant = validate_runner()
    cluster = new_cluster_id()
    root, env = prepare(temp, run, attempt, service, cluster)
    emit("allocated", variant=variant, job=imports.JOB, service=service, cluster=cluster,
         root=root.name, slot_limit=16, copy_marker_limit=26 if variant == "functional" else 6)
    status = 1
    try:
        status = run_module(["infra.core.migrate", "--target", "0009_provider_diagnostics"], env, 60)
        if status == 0:
            status = 1
            status = run_module(["tests.integration.core.durable_import"], env, 300)
    finally:
        complete = observe_after_proof(root, cluster, service)
        if not complete and status == 0:
            status = 1
    return status


if __name__ == "__main__":
    raise SystemExit(main())
