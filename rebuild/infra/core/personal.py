"""Personal Windows profile. Start only the two explicitly provisioned databases."""
import argparse
from contextlib import contextmanager, ExitStack, nullcontext
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from ipaddress import ip_address
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import threading
import time
from uuid import UUID, uuid4

from sqlalchemy import text
from sqlalchemy.engine import make_url

from infra.core import install_profile as profile, migrate
from services.api import db
from services.api.settings import Settings

HOST = "127.0.0.1"
need = profile.need
# Loaded-host audit: first initialization alone reached 98.2 s and first
# entry exceeded 40 s. These are bounded allowances, not speed targets.
STORE_SECONDS, FIRST_STORE_SECONDS = 90, 150
ENTRY_SECONDS, FIRST_ENTRY_SECONDS = 40, 90
FIRST_MIGRATION_SECONDS = 90


def _code(error):
    return error.code if type(error) is profile.ProfileError else "unconfirmed"


def _report(message, *, failed=False):
    try:
        print(message, file=sys.stderr if failed else sys.stdout, flush=True)
    except (OSError, ValueError):
        # A closed console must never skip settlement of an owned process.
        pass


def _launch_elapsed(ports, label):
    started = getattr(ports, "launch_started", None)
    if type(started) is float:
        _report(f"{label} in {time.monotonic()-started:.3f} s from Python launcher entry")


@contextmanager
def _managed(label, close, *, enabled):
    """Always settle. Keep the first fault even if a later cleanup also fails."""
    primary = None
    try:
        yield
    except BaseException as error:
        primary = error
        raise
    finally:
        started = time.monotonic()
        if enabled:
            _report(f"{label} stopping")
        try:
            close()
        except BaseException as error:
            detail = f"{label} shutdown needs inspection ({_code(error)}). Keep the profile stopped."
            if enabled:
                _report(detail, failed=True)
            if primary is None:
                raise
            primary.add_note(detail)
        else:
            if enabled:
                _report(f"{label} shutdown verified in {time.monotonic()-started:.3f} s")


def prepare(root, ports, *, investigations=False, defense=False, review=False, workbench=False, restore_pending=False):
    """Provision two disjoint, initially empty databases. Never adopt old data."""
    need(not restore_pending or workbench, "wrong_profile")
    need(sum((investigations, defense, review, workbench)) <= 1, "wrong_profile")
    profile.canonical(root, new=True)
    root.mkdir()
    ports.protect(root)
    profile.write(root, "operation.lock", b"0", ports, fresh=True)
    with ports.lock(root):
        profile.write(root, "setup-code.txt", secrets.token_urlsafe(24).encode(), ports, fresh=True)
        (root / "history-data").mkdir()
        ids = {}
        for name in ("history", "core"):
            ids[name] = profile.prepare(root / name, ports)["installation_id"]
        need(ids["history"] != ids["core"])
        ids["principal_id"] = str(uuid4())
        if investigations:
            ids["edition"] = "personal-ai-v1"
        elif workbench:
            ids["edition"] = "personal-workbench-v1"
        elif review:
            ids["edition"] = "personal-review-v1"
        elif defense:
            ids["edition"] = "personal-defense-v1"
        profile.write(root, "restore.pending" if restore_pending else "personal.json", profile.encoded(ids), ports, fresh=True)


def _settings(root, ports):
    data = profile.decode(profile.read(root, "config.json", ports))
    return Settings(data["database_url"], Path(data["artifact_root"]))


def _stopped_store(root, expected, ports, handle, report_stop):
    started = time.monotonic()
    receipt = profile.checked(root, ports, lock_handle=handle)
    need(receipt["installation_id"] == expected)
    state = profile.owned(root, receipt, ports, require_tcp_health=report_stop)
    need(not state["Running"] and state["Status"] in ("created", "exited"), "already_running")
    if report_stop:
        from infra.core.workbench_update import check_stop
        need(receipt["image_id"] == profile.IMAGE, "wrong_profile")
        check_stop(state, allow_new=True)
        label = "History" if root.name == "history" else "Core"
        _report(f"{label} receipt and stopped state verified in {time.monotonic()-started:.3f} s")
    return receipt, state


def _final_health(state):
    # The pinned image's setup server listens only on a Unix socket. Require
    # the current launch's successful TCP health probe, never an old result
    # or a "ready" line from the temporary server.
    from infra.core.workbench_update import _utc
    health = state.get("Health", {})
    if health.get("Status") != "healthy" or not health.get("Log"):
        return False
    last = health["Log"][-1]
    return (last["ExitCode"] == 0 and state["Pid"] > 0
            and _utc(state["StartedAt"]) <= _utc(last["Start"]) <= _utc(last["End"]))


@contextmanager
def _database(root, expected, ports, *, report_stop=False, locked=None, stops=None):
    # Hold the store lock from observation to verified shutdown. A Workbench
    # launch already holds Core's lock from the initial pair preflight.
    if locked is None:
        profile.checked(root, ports)
    with (ports.lock(root) if locked is None else nullcontext(locked)) as handle:
        receipt, state = _stopped_store(root, expected, ports, handle, report_stop)
        first = report_stop and state["Status"] == "created"
        if stops is not None and not first:
            from infra.core.workbench_update import _utc
            stops.append(_utc(state["FinishedAt"]))
        container = receipt["container_id"]
        label = "History" if root.name == "history" else "Core"
        prior_start = state.get("StartedAt")
        generation = pid = None

        def check_generation(observed):
            # An immutable container ID does not prove that a *process* is
            # still ours after an out-of-band stop and restart.
            if report_stop:
                need(generation is not None, "stop_unconfirmed")
                need(observed.get("StartedAt") == generation, "store_start_changed")
                if observed["Running"]:
                    need(observed.get("Pid") == pid, "store_start_changed")

        def stop():
            state = profile.owned(root, receipt, ports)
            # Cleanup can inspect an uncertain start but cannot claim it.
            check_generation(state)
            if state["Running"]:
                ports.docker_call(["container", "stop", "--time", "20", container])
                state = profile.owned(root, receipt, ports)
            need(not state["Running"] and state["Status"] == "exited" and state["Pid"] == 0
                 and state["ExitCode"] == 0 and not state["OOMKilled"], "stop_unconfirmed")
            if report_stop:
                from infra.core.workbench_update import check_stop
                check_stop(state)
                check_generation(state)

        with _managed(label, stop, enabled=report_stop):
            started = ports.clock()
            budget = FIRST_STORE_SECONDS if first else STORE_SECONDS
            deadline = started + budget
            next_progress = started + 10
            timeout = "store_ready_timeout" if report_stop else "start_unconfirmed"
            if report_stop:
                mode = "initialization" if first else "returning start"
                _report(f"{label} {mode} requested ({budget} s limit)")
            ports.docker_call(["container", "start", container])
            if report_stop:
                _report(f"{label} start returned in {ports.clock()-started:.3f} s")
            probes = 0
            inspecting = paused = 0.0
            while True:
                # One inspection after a successful start establishes which
                # process to settle even if the command itself returned late.
                probe_start = ports.clock()
                if not report_stop or generation is not None:
                    need(probe_start < deadline, timeout)
                state = profile.owned(root, receipt, ports, require_tcp_health=report_stop, startup_probe=report_stop)
                need(state["Running"], "store_early_exit" if report_stop else "start_unconfirmed")
                if report_stop and generation is None:
                    from infra.core.workbench_update import _utc
                    stamp = state.get("StartedAt")
                    pid = state.get("Pid")
                    need(type(pid) is int and pid > 0 and stamp and _utc(stamp) and stamp != prior_start,
                         "store_start_changed")
                    generation = stamp
                else:
                    check_generation(state)
                healthy = _final_health(state) if report_stop else state.get("Health", {}).get("Status") == "healthy"
                observed = ports.clock()
                need(observed < deadline, timeout)
                probes += 1
                inspecting += observed - probe_start
                if healthy:
                    break
                if report_stop and observed >= next_progress:
                    _report(f"{label} waiting for final TCP health ({observed-started:.1f}/{budget} s). "
                            "Keep this window open.")
                    next_progress = observed + 10
                if report_stop:
                    # The pinned image probes every two seconds. Sample at
                    # one-second intervals including inspection, keeping a
                    # short rest on slow hosts and respecting the deadline.
                    pause = min(deadline - observed, max(0.25, 1 - (observed - probe_start)))
                    ports.pause(pause)
                    paused += ports.clock() - observed
                else:
                    ports.pause()
            if report_stop:
                _report(f"{label} final health verified in {ports.clock()-started:.3f} s "
                        f"({probes} inspections, {inspecting:.3f} s checking, {paused:.3f} s waiting)")
            yield _settings(root, ports)


def _certificate(root, ports):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization as fmt
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    now = datetime.now(timezone.utc)
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "OmniForge local core")])
    certificate = (x509.CertificateBuilder().issuer_name(subject).subject_name(subject)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(days=7))
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ip_address(HOST))]), False)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
        .sign(key, hashes.SHA256()))
    profile.write(root, "core.key", key.private_bytes(fmt.Encoding.PEM, fmt.PrivateFormat.PKCS8,
                  fmt.NoEncryption()), ports, fresh=True)
    profile.write(root, "core.pem", certificate.public_bytes(fmt.Encoding.PEM), ports, fresh=True)
    return certificate.fingerprint(hashes.SHA256()).hex()


def _principal(settings, engine, principal, token, target=migrate.GROUP1, *, clock=time.monotonic):
    current = False
    if target in (migrate.GROUP3, migrate.GROUP4, migrate.GROUP5):
        # A defense profile starts empty. A changed launcher or profile label
        # cannot authorize an in-place upgrade of an older personal database.
        from sqlalchemy import inspect
        with engine.connect() as conn:
            db.admit_runtime_connection(settings, engine, conn)
            tables = set(inspect(conn).get_table_names())
            if tables:
                need("alembic_version" in tables and db.migration_at(conn) == target, "wrong_profile")
                current = target == migrate.GROUP5
    if not current:
        if target == migrate.GROUP5:
            started = clock()
            _report("First Core migration starting")
        migrate.upgrade(target, settings=settings, engine=engine)
        if target == migrate.GROUP5:
            # Allow the bounded SQL operations to settle in their own
            # transaction. Never abandon or retry a migration in a thread.
            elapsed = clock() - started
            _report(f"First Core migration completed in {elapsed:.3f} s")
            need(elapsed < FIRST_MIGRATION_SECONDS, "migration_over_budget")
    with engine.begin() as conn:
        db.admit_runtime_connection(settings, engine, conn)
        if target == migrate.GROUP5:
            # A returning Workbench has no migration to run. Recheck on the
            # admitted write connection before touching the owner binding.
            need(db.migration_at(conn) == target, "wrong_profile")
        digest = sha256(token.encode("ascii")).hexdigest()
        # The setup process created this profile and reserved its ID. Only an
        # empty installation may be initialized, never map by label or first row.
        conn.execute(text("LOCK TABLE principals IN SHARE ROW EXCLUSIVE MODE"))
        if not conn.execute(text("SELECT EXISTS(SELECT 1 FROM principals)")).scalar_one():
            need(not conn.execute(text("SELECT EXISTS(SELECT 1 FROM cases)")).scalar_one())
            conn.execute(text("INSERT INTO principals (id,label,token_hash) VALUES (:id,'owner',:digest)"),
                         {"id": principal, "digest": digest})
            if target == migrate.GROUP5:
                from services.api.workbench.access import provision
                provision(conn, principal)
        need(conn.execute(text("SELECT token_hash FROM principals WHERE id=:id"),
                          {"id": principal}).scalar_one() == digest, "pairing_mismatch")


@contextmanager
def _serve_core(root, session, ports, settings, principal, *, owner_port=None, ai_factory=None,
                defense=False, review=False, workbench=False, history_settings=None, local_oidc=False, previous_stop=None):
    phase = time.monotonic()
    import uvicorn
    from services.api.app import create_app
    token = profile.read(root / "core", "auth-token", ports).decode("ascii")
    engine = db.engine_for(settings)

    def dispose():
        need(engine.pool.checkedout() == 0, "outstanding_checkouts")
        engine.dispose()

    with _managed("Core connections", dispose, enabled=workbench):
        need(not defense or (owner_port is not None and ai_factory is None), "wrong_profile")
        need(not workbench or review and history_settings is not None, "wrong_profile")
        need(not review or defense, "wrong_profile")
        target = migrate.GROUP2 if owner_port is not None else migrate.GROUP1
        if defense:
            target = migrate.GROUP5 if workbench else (migrate.GROUP4 if review else migrate.GROUP3)
        if workbench:
            _report(f"Core runtime and connection pool prepared in {time.monotonic()-phase:.3f} s")
            started = ports.clock()
            _report("Core schema and owner check starting")
        _principal(settings, engine, principal, token, target, clock=ports.clock)
        if workbench:
            _report(f"Core schema and owner verified in {ports.clock()-started:.3f} s")
            phase = time.monotonic()
        from services.api.evidence import reconcile
        reconcile(engine, settings.artifact_root, limit=20)
        if workbench:
            _report(f"Local evidence reconciled in {time.monotonic()-phase:.3f} s")
            phase = time.monotonic()
        runtime = defense_owner = None
        if owner_port is not None:
            from services.api.ai_runtime import owner_witness
            current = owner_witness(owner_port, token)
            if defense:
                defense_owner = current
            else:
                from services.api.ai_runtime import Runtime
                from adapters.secrets.flash import FlashKeys
                runtime = ai_factory(current) if ai_factory else Runtime(FlashKeys(root, ports=ports), current)
        def history_ready():
            import psycopg
            from services.api.workbench.measure import phase
            url = make_url(history_settings.database_url).set(drivername="postgresql")
            with phase("history_connect"):
                connection = psycopg.connect(url.render_as_string(hide_password=False), connect_timeout=2,
                                             options="-c statement_timeout=2000 -c default_transaction_read_only=on")
            with connection as conn, phase("history_query"):
                return conn.execute("SELECT 1").fetchone() == (1,)

        def comparison(scope):
            from infra.core import personal_rehearsal
            return personal_rehearsal.comparison(root, ports, scope)

        def backup_status():
            from infra.core import workbench_backup
            return workbench_backup.status(root, ports)

        if local_oidc:
            from infra.core.workbench_oidc import activate
            activate(root, session, ports, engine, principal, owner_port, backup_status)

        app = create_app(settings, runtime_engine=engine, expected_migration=target,
                         group1_principal_id=principal, investigation_runtime=runtime,
                         defense_owner=defense_owner, workbench_history=history_ready if workbench else None,
                         workbench_backup=backup_status if workbench else None, workbench_previous_stop=previous_stop,
                         workbench_comparison=comparison if workbench else None)
        if workbench:
            # Supplied in-process by the verified launcher. Never derive a label
            # from client input, a local directory name or the principal ID.
            app.state.release_identity = getattr(ports, "release_identity", None)
            _report(f"Core application built in {time.monotonic()-phase:.3f} s")
            phase = time.monotonic()
        cert_hash = _certificate(session, ports)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            listener.bind((HOST, 0))
            port = listener.getsockname()[1]
            server = uvicorn.Server(uvicorn.Config(app, loop="asyncio", http="h11", ws="none",
                ssl_certfile=str(session / "core.pem"), ssl_keyfile=str(session / "core.key"),
                proxy_headers=False, lifespan="on", timeout_graceful_shutdown=10,
                log_config=None, access_log=False, log_level="warning"))
            finished = threading.Event()

            def serve():
                if workbench:
                    from infra.core import transport_diagnostics
                    transport_diagnostics.serve(server, listener, _report)
                else:
                    server.run(sockets=[listener])
                finished.set()

            worker = threading.Thread(target=serve, name="personal-core")

            def stop_server():
                server.should_exit = True
                worker.join(20)
                need(not worker.is_alive() and finished.is_set(), "core_stop_unconfirmed")

            worker.start()
            with _managed("Core service", stop_server, enabled=workbench):
                deadline = time.monotonic() + 20
                while not server.started:
                    need(worker.is_alive() and time.monotonic() < deadline, "core_start_failed")
                    time.sleep(0.05)
                need(worker.is_alive() and time.monotonic() < deadline, "core_start_failed")
                profile.write(session, "pair.json", profile.encoded({
                    **({"edition": "workbench"} if workbench else {}),
                    "base_url": f"https://{HOST}:{port}", "principal_id": str(principal),
                    "token": token, "tls_sha256": cert_hash}), ports, fresh=True)
                if workbench:
                    _report(f"Core TLS service and pairing file ready in {time.monotonic()-phase:.3f} s")
                yield server


def _child_environment(root, session, ports, history):
    allowed = {"SYSTEMROOT", "WINDIR", "TEMP", "TMP", "SYSTEMDRIVE", "USERPROFILE", "LOCALAPPDATA", "APPDATA"}
    env = {key: value for key, value in os.environ.items() if key.upper() in allowed}
    url = make_url(history.database_url).set(drivername="postgresql").update_query_dict({"sslmode": "disable"})
    env.update(ARTEX_PG_DSN=url.render_as_string(hide_password=False),
               ARTEX_CONFIG=str(session / "no-external-config.json"),
               OMNIFORGE_CORE_PAIRING_FILE=str(session / "pair.json"),
               OMNIFORGE_SETUP_SHA256=sha256(profile.read(root, "setup-code.txt", ports)).hexdigest(),
               OMNIFORGE_OWNER_PIPE="1")
    return env


def _wait_for_entry(process, ready, reader, *, clock=time.monotonic, deadline=None, started=None):
    if deadline is None:
        deadline = clock() + ENTRY_SECONDS
    next_progress = started + 10 if started is not None else None
    while True:
        matched = ready.wait(0.1)
        need(process.poll() is None, "entry_early_exit")
        # The reader can finish between wait() and is_alive().
        need(matched or reader.is_alive() or ready.is_set(), "entry_marker_missing")
        observed = clock()
        need(observed < deadline, "entry_timeout")
        if matched:
            return
        if next_progress is not None and observed >= next_progress:
            _report(f"Waiting for browser entry ({observed-started:.1f}/{deadline-started:g} s). "
                    "Keep this window open.")
            next_progress = observed + 10


@contextmanager
def _entry(root, session, ports, history, port, *, investigations=False, defense=False, review=False, workbench=False,
           history_only=False, local_oidc=False, first_use=False):
    binary = root / "omniforge.exe"
    profile.node(binary)
    ports.private(binary)
    env = _child_environment(root, session, ports, history)
    if investigations:
        env["OMNIFORGE_INVESTIGATIONS"] = "1"
    if defense:
        env["OMNIFORGE_DEFENSE"] = "1"
        if workbench:
            env["OMNIFORGE_WORKBENCH"] = "1"
            if local_oidc:
                ports.private(session / "oidc.json")
                env["OMNIFORGE_WORKBENCH_OIDC"] = "1"
        elif review:
            env["OMNIFORGE_REVIEW"] = "1"
        if history_only:
            env["OMNIFORGE_DEFENSE_HISTORY_ONLY"] = "1"
    args = [str(binary), "-addr", f"{HOST}:{port}", "-proxy=", "-data", str(root / "history-data")]
    if workbench:
        args.append("-workbench-edition")
    elif review:
        # Older binaries must reject this invocation before store initialization.
        args.append("-review-edition")
    ready = threading.Event()

    def consume():
        with process.stdout:
            marker = "OMNIFORGE-WORKBENCH-READY" if workbench else (
                "OMNIFORGE-REVIEW-READY" if review else "OMNIFORGE-READY")
            expected = f"{marker} {HOST}:{port}".encode("ascii")
            complete = True
            while chunk := process.stdout.readline(512):
                if complete and chunk in (expected + b"\n", expected + b"\r\n"):
                    ready.set()
                complete = chunk.endswith(b"\n")

    reader = threading.Thread(target=consume, name="entry-readiness")

    def stop_entry():
        try:
            process.stdin.close()
        finally:
            try:
                exit_code = process.wait(timeout=15)
                need(exit_code == 0, "entry_abnormal_exit")
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
                raise profile.ProfileError("entry_forced_stop") from None
            finally:
                if reader.ident is not None:
                    reader.join(5)
                    need(not reader.is_alive(), "entry_reader_unconfirmed")
                else:
                    process.stdout.close()

    budget = FIRST_ENTRY_SECONDS if workbench and first_use else ENTRY_SECONDS
    started = ports.clock()
    process = subprocess.Popen(args, cwd=root, stdin=subprocess.PIPE,
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env,
        creationflags=subprocess.CREATE_NO_WINDOW)
    with _managed("Browser entry", stop_entry, enabled=workbench):
        if workbench:
            _report(f"Browser process spawned in {ports.clock()-started:.3f} s ({budget} s limit)")
        reader.start()
        _wait_for_entry(process, ready, reader, clock=ports.clock, deadline=started + budget,
                        started=started if workbench else None)
        yield process


@contextmanager
def _phase(label, operation, *, enabled):
    if not enabled:
        with operation as resource:
            yield resource
        return
    start = time.monotonic()
    _report(f"{label} starting")
    opened = False
    try:
        with operation as resource:
            opened = True
            _report(f"{label} ready in {time.monotonic()-start:.3f} s")
            yield resource
    except BaseException as error:
        if not opened:
            _report(f"{label} failed after {time.monotonic()-start:.3f} s ({_code(error)}). "
                    "Check the shutdown results before retrying.", failed=True)
        raise


@contextmanager
def application(root, ports, port, *, history_only=False, ai_factory=None, defense_mode=False, review_mode=False, workbench_mode=False, local_oidc=False):
    import tempfile
    started = time.monotonic()
    profile.canonical(root)
    ports.private(root, protected=True)
    profile.node(root / "history-data", directory=True)
    need(1024 <= port <= 65535, "invalid_port")
    with ports.lock(root), ExitStack() as stack:
        ids = profile.decode(profile.read(root, "personal.json", ports))
        need(ids["history"] != ids["core"])
        need(ids.get("edition") in (None, "personal-ai-v1", "personal-defense-v1", "personal-review-v1", "personal-workbench-v1"), "unsupported_edition")
        investigations = ids.get("edition") == "personal-ai-v1"
        review = ids.get("edition") == "personal-review-v1"
        need(type(review_mode) is bool and review_mode == review, "wrong_profile")
        workbench = ids.get("edition") == "personal-workbench-v1"
        need(type(workbench_mode) is bool and workbench_mode == workbench, "wrong_profile")
        need(type(local_oidc) is bool and (not local_oidc or workbench), "wrong_profile")
        if workbench:
            identity = getattr(ports, "release_identity", None)
            if identity is not None:
                need(getattr(ports, "release_profile", None) == ids, "profile_changed")
                print(f"Personal 6 · {identity[0]} · {identity[1]}", flush=True)
            preflight(port)
            profile.node(root / "omniforge.exe")
            ports.private(root / "omniforge.exe")
        review = review or workbench
        need(not review or not history_only, "wrong_profile")
        need(not review or port != 8807, "reserved_port")
        defense = ids.get("edition") == "personal-defense-v1"
        need(type(defense_mode) is bool and defense == defense_mode, "wrong_profile")
        defense = defense or review
        need(not defense or port not in (8787, 8797), "reserved_port")
        need(ai_factory is None or investigations, "wrong_profile")
        core_lock = stops = None
        if workbench:
            # Require both stores to be clean before starting either. Check
            # History just once, immediately before its start. Hold Core's
            # lock throughout, rechecking ownership after the History wait.
            stops = []
            core = root / "core"
            profile.checked(core, ports)
            core_lock = stack.enter_context(ports.lock(core))
            need(core_lock is not None)
            try:
                _stopped_store(core, ids["core"], ports, core_lock, True)
            except Exception as error:
                _report(f"Core preflight needs inspection ({_code(error)}). Neither store started.", failed=True)
                raise
            _report(f"Profile, port and Core preflight completed in {time.monotonic()-started:.3f} s")
        def open_phase(label, resource):
            return stack.enter_context(_phase(label, resource, enabled=workbench))

        history = open_phase("History", _database(root / "history", ids["history"], ports,
                                                  report_stop=workbench, stops=stops))
        session = Path(stack.enter_context(tempfile.TemporaryDirectory(dir=root)))
        ports.protect(session)
        server = None
        previous_stop = None
        if not history_only:
            settings = open_phase("Core", _database(root / "core", ids["core"], ports, report_stop=workbench,
                                                    locked=core_lock, stops=stops))
            if workbench and len(stops) == 2:
                previous_stop = max(stops)
            if workbench and getattr(ports, "finish_loading", None) is not None:
                _report("Finishing local service imports before pairing")
                ports.finish_loading()
            server = open_phase("Pairing", _serve_core(root, session, ports, settings, UUID(ids["principal_id"]),
                owner_port=port if investigations or defense else None, ai_factory=ai_factory, defense=defense, review=review,
                workbench=workbench, history_settings=history, local_oidc=local_oidc, previous_stop=previous_stop))
        go = open_phase("Browser entry", _entry(root, session, ports, history, port, investigations=investigations,
                                        defense=defense, review=review, workbench=workbench, history_only=history_only,
                                        local_oidc=local_oidc, first_use=workbench and previous_stop is None))
        if workbench:
            from infra.ide import workbench as editor
            stack.callback(editor.shutdown)
            need(go.poll() is None, "entry_early_exit")
            need(server.started and not server.should_exit and not server.force_exit
                 and len(server.servers) == 1 and server.servers[0].is_serving(), "core_start_failed")
            _launch_elapsed(ports, "Local services ready")
        yield go, server
    if workbench:
        _report("Workbench entry, Core and History stopped cleanly.")


def rotate_workbench(root, ports):
    """Offline installation-owner operation. No concurrent application or worker."""
    from services.api.workbench import access
    profile.canonical(root)
    ports.private(root, protected=True)
    with ports.lock(root):
        ids = profile.decode(profile.read(root, "personal.json", ports))
        need(ids.get("edition") == "personal-workbench-v1", "wrong_profile")
        with _database(root / "core", ids["core"], ports) as settings:
            engine = db.engine_for(settings)
            try:
                with engine.begin() as conn:
                    db.admit_runtime_connection(settings, engine, conn)
                    need(db.migration_at(conn) == migrate.GROUP5, "wrong_profile")
                    access.rotate(conn, access.current(conn, UUID(ids["principal_id"])))
            finally:
                engine.dispose()


def preflight(port):
    need(1024 <= port <= 65535 and port not in (8787, 8788, 8797, 8798, 8807, 8808, 8817, 8818),
         "reserved_port")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        try:
            probe.bind((HOST, port))
        except OSError:
            raise profile.ProfileError("port_unavailable") from None


def main(*, ports=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "prepare-investigations", "prepare-defense",
                                           "run", "history-only", "run-defense", "defense-history-only",
                                           "prepare-review", "run-review", "prepare-workbench", "run-workbench", "run-workbench-oidc", "rotate-workbench"))
    parser.add_argument("root", type=Path)
    parser.add_argument("--port", type=int)
    args = parser.parse_args()
    try:
        if ports is None:
            ports = profile.WindowsPorts()
        if args.action == "rotate-workbench":
            rotate_workbench(args.root, ports)
            print("Workspace generation rotated. Reopen the installation and review grants.")
            return 0
        if args.action in ("prepare", "prepare-investigations", "prepare-defense", "prepare-review", "prepare-workbench"):
            if args.action == "prepare-workbench":
                preflight(8827 if args.port is None else args.port)
            prepare(args.root, ports, investigations=args.action == "prepare-investigations",
                    defense=args.action == "prepare-defense", review=args.action == "prepare-review",
                    workbench=args.action == "prepare-workbench")
            print("Prepared. Install the static executable in the owner profile before running.")
            return 0
        defense = args.action in ("run-defense", "defense-history-only")
        workbench = args.action in ("run-workbench", "run-workbench-oidc")
        review = args.action == "run-review"
        if args.port is None:
            args.port = 8827 if workbench else 8817 if review else (8807 if defense else 8787)
        with application(args.root, ports, args.port, defense_mode=defense, review_mode=review, workbench_mode=workbench,
                         local_oidc=args.action == "run-workbench-oidc",
                         history_only=args.action in ("history-only", "defense-history-only")) as (go, server):
            try:
                print(f"Ready at http://{HOST}:{args.port}/login/ (Ctrl+C to close)", flush=True)
                while go.poll() is None:
                    if workbench:
                        need(server.started and not server.should_exit and not server.force_exit
                             and len(server.servers) == 1 and server.servers[0].is_serving(),
                             "browser_service_lost")
                    time.sleep(0.3)
            except KeyboardInterrupt:
                pass
        return 0
    except Exception as failure:
        code = _code(failure)
        if code == "operation_busy":
            action = "Use the existing window or wait for the current operation to finish."
        else:
            action = "Review the shutdown results. If any stop is unconfirmed, keep the profile stopped for inspection."
        _report(f"Personal profile unavailable ({code}). {action}", failed=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
