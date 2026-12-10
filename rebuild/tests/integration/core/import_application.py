"""PREPARED normal Linux server proof; requires Main's separate runtime release."""
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
from urllib.parse import urlencode
from unittest.mock import patch
from uuid import UUID, uuid4

from sqlalchemy import text
from sqlalchemy.exc import OperationalError

from services.api import evidence, evidence_import as imports
from services.api.db import engine_for
from services.api.import_activation import ApplicationActivation, BUDGET
from services.api.settings import Settings
from services.api.streams import PrincipalContext
from tests.integration.core.worker_authority import snapshot, schema_projection

MODULE = "tests.integration.core.import_application"
TOKEN = "public-managed-import-proof-token"
CSV = b"name,value\r\nsynthetic,001\r\n"
CAPTURE = "2026-12-01T12:34:56.123456+05:30"
EXTRACTED = b'{"columns":["name","value"],"rows":[["synthetic","001"]]}'
INTERRUPTED = CSV + b"interrupted,source\r\n"
INTERRUPTED_EXTRACTED = b'{"columns":["name","value"],"rows":[["synthetic","001"],["interrupted","source"]]}'


def require(condition, label):
    if not condition:
        raise AssertionError(label)


def configured():
    if sys.platform != "linux" or os.environ.get("OMNIFORGE_APP_PROOF_RELEASE") != "managed-import-a-v1":
        raise RuntimeError("Explicit normal application proof release required")
    settings = Settings.from_env()
    if settings is None or settings.imports is None:
        raise RuntimeError("Explicit normal configuration required")
    return settings


def ordinary_environment():
    return {key: value for key, value in os.environ.items() if not key.startswith("OMNIFORGE_APP_PROOF_")}


def run_child(receipt, label, args, *, data=None, expected=0):
    env = None if args[0] == MODULE else ordinary_environment()
    result = subprocess.run([sys.executable, "-B", "-m", *args], input=data, capture_output=True,
                            timeout=20, check=False, env=env)
    # All inputs/outputs in this explicitly released proof are synthetic; do not
    # print commands, credentials or config. Preserve bounded safe result bytes.
    require(len(result.stdout) <= 16384 and len(result.stderr) <= 65536, "child_output_bound")
    (receipt / f"{label}.stdout").write_bytes(result.stdout)
    (receipt / f"{label}.stderr").write_bytes(result.stderr)
    (receipt / f"{label}.json").write_text(json.dumps({"child": label, "actual_exit": result.returncode,
                                                    "expected_exit": expected}), encoding="utf-8")
    print(json.dumps({"child": label, "actual_exit": result.returncode, "expected_exit": expected}), flush=True)
    require(result.returncode == expected, "child_exit")
    return result


@contextmanager
def server(receipt, label, port):
    with (receipt / f"{label}.stdout").open("wb", buffering=0) as out, (receipt / f"{label}.stderr").open("wb", buffering=0) as err:
        child = subprocess.Popen([sys.executable, "-B", "-m", "infra.core.serve", "--port", str(port)],
                                 stdout=out, stderr=err, env=ordinary_environment())
        try:
            deadline = time.monotonic() + 20
            while True:
                require(child.poll() is None, "server_early_exit")
                try:
                    with urlopen(f"http://127.0.0.1:{port}/api/v1/system/health", timeout=1) as response:
                        if response.status == 200:
                            break
                except (URLError, TimeoutError):
                    pass
                require(time.monotonic() < deadline, "server_start_deadline")
                time.sleep(.05)
            yield
        finally:
            forced = False
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=12)
                except subprocess.TimeoutExpired:
                    forced = True
                    # Child inherits the outer controller's process group. Kill
                    # only this root here; Main's outer controller owns the group.
                    child.kill()
                    child.wait(timeout=5)
            with (receipt / f"{label}.stderr").open("rb") as log:
                log.seek(0, 2)
                log.seek(max(0, log.tell() - 65536))
                shutdown = b"Application shutdown complete." in log.read(65536)
            settled = {"server": label, "exit": child.returncode, "forced": forced,
                       "lifespan_shutdown": shutdown, "has_exited": child.poll() is not None}
            (receipt / f"{label}-settlement.json").write_text(json.dumps(settled), encoding="utf-8")
            print(json.dumps(settled), flush=True)
            require(not forced and shutdown and child.returncode in (0, -signal.SIGTERM), "server_shutdown_unconfirmed")


def http(port, path, *, data=None, key=None, token=TOKEN):
    headers = {"Authorization": "Bearer " + token}
    if data is not None:
        headers.update({"Content-Type": "text/csv", "Idempotency-Key": key})
    request = Request(f"http://127.0.0.1:{port}" + path, data=data, headers=headers)
    try:
        response = urlopen(request, timeout=10)
    except HTTPError as error:
        response = error
    with response:
        body = response.read(2 * 1024 * 1024 + 1)
        require(len(body) <= 2 * 1024 * 1024, "response_bound")
        return response.status, body


def inventory(root):
    result = {}
    directories = [root / "staging", root / "blobs", root / "import-v1-capacity"]
    with os.scandir(root / BUDGET) as slots:
        for count, slot in enumerate(slots, 1):
            require(count <= 256 and not slot.is_symlink() and slot.is_dir(follow_symlinks=False), "inventory_slots")
            directories.append(Path(slot.path))
    paths = [root / "import-application.json"]
    for directory in directories:
        with os.scandir(directory) as files:
            for item in files:
                require(len(paths) < 4096 and not item.is_symlink() and item.is_file(follow_symlinks=False), "inventory_files")
                paths.append(Path(item.path))
    for path in paths:
        with path.open("rb") as source:
            data = source.read(2 * imports.MAX_INPUT + 1)
        require(len(data) <= 2 * imports.MAX_INPUT, "inventory_size")
        result[str(path.relative_to(root))] = [len(data), hashlib.sha256(data).hexdigest()]
    return result


def protected_state(engine, active, principal, case_id, key):
    with engine.begin() as conn:
        active.check_connection(conn)
        row = imports.journal_row(conn, imports.operation_key(principal, case_id, key), locked=False)
        associations = conn.execute(text("SELECT id FROM artifact_associations WHERE case_id=:case ORDER BY id"), {"case": case_id}).scalars().all()
        state = {"case_revision": conn.execute(text("SELECT revision FROM cases WHERE id=:case"), {"case": case_id}).scalar_one(),
                 "journal": None if row is None else hashlib.sha256(json.dumps(dict(row), sort_keys=True).encode()).hexdigest(),
                 "associations": hashlib.sha256(json.dumps([evidence.association(conn, identifier) for identifier in associations],
                    sort_keys=True, default=str).encode()).hexdigest()}
        artifacts = conn.execute(text("SELECT md5(row_to_json(t)::text) FROM artifacts t ORDER BY id LIMIT 514")).scalars().all()
        require(len(artifacts) <= 513, "artifact_snapshot_bound")
        state["artifact_rows"] = sorted(artifacts)
    state["files"] = inventory(active.root)
    state["reservations"] = sorted(path.name for path in (active.root / BUDGET).iterdir())
    return state


def authority_after_lookup(engine, active, importer, context, case_id, key, identity, fingerprint, previous):
    """A separate synthetic seam: real mutations after prepare read the receipt."""
    outcomes = []
    for action, expected in (("revoke", 403), ("rotate", 401)):
        before = protected_state(engine, active, context.principal_id, case_id, key)
        try:
            with engine.begin() as conn:
                active.check_connection(conn)
                if action == "revoke":
                    changed = conn.execute(text("UPDATE case_grants SET can_write=false WHERE principal_id=:p AND case_id=:c"),
                                           {"p": context.principal_id, "c": case_id}).rowcount
                else:
                    changed = conn.execute(text("UPDATE principals SET token_hash=:h WHERE id=:p"),
                                           {"p": context.principal_id, "h": "f" * 64}).rowcount
                require(changed == 1, "post_lookup_mutation_row")
            try:
                importer.settle(context, case_id, key, identity, fingerprint, 2,
                                imports.parse_capture(None), previous, None)
            except imports.HTTPException as error:
                require(error.status_code == expected, "post_lookup_authority_denied")
            else:
                raise AssertionError("post_lookup_receipt_disclosed")
            after = protected_state(engine, active, context.principal_id, case_id, key)
            require(before == after, "post_lookup_denial_preserves_state")
            outcomes.append({"action": action, "receipt_read_pending": True, "mutation_committed": True,
                             "denied_status": expected, "state_unchanged": True})
        finally:
            with engine.begin() as conn:
                active.check_connection(conn)
                conn.execute(text("UPDATE case_grants SET can_write=true WHERE principal_id=:p AND case_id=:c"),
                             {"p": context.principal_id, "c": case_id})
                conn.execute(text("UPDATE principals SET token_hash=:h WHERE id=:p"),
                             {"p": context.principal_id, "h": context.token_digest})
    return outcomes


def child(mode, principal, case_id, key):
    settings = configured()
    engine = engine_for(settings)
    try:
        active = ApplicationActivation.load(settings)
        active.check_database(engine)
        context = PrincipalContext(UUID(principal), hashlib.sha256(TOKEN.encode()).hexdigest())
        if mode in ("pending", "verification-failure"):
            importer = imports.ImportService(settings, lambda: engine)
            importer.activation = active
            identity = imports.operation_key(context.principal_id, UUID(case_id), key)
            original = INTERRUPTED
            fingerprint = imports.digest({"domain": "import-v1", "case": case_id,
                "sha256": hashlib.sha256(original).hexdigest(), "bytes": len(original), "name": "source.csv",
                "mime": "text/csv", "captured_at": None, "expected_revision": 2})
            previous, parsed = importer.prepare(context, UUID(case_id), identity, fingerprint, original, "source.csv", "text/csv", imports.MAX_INPUT)
            if mode == "verification-failure":
                require(previous is not None and previous.status == "pending", "read_pending_before_verification_failure")
                authority = authority_after_lookup(engine, active, importer, context, UUID(case_id), key,
                                                   identity, fingerprint, previous)
                (Path(os.environ["OMNIFORGE_APP_PROOF_RECEIPT"]) / "authority-after-lookup.json").write_text(
                    json.dumps(authority), encoding="utf-8")
                failure = OperationalError("synthetic post-read identity failure", {}, OSError())
                try:
                    with patch.object(ApplicationActivation, "check_connection", side_effect=failure):
                        importer.settle(context, UUID(case_id), key, identity, fingerprint, 2,
                                        imports.parse_capture(None), previous, None)
                except imports.Problem as error:
                    require(error.code == "import_recheck_unavailable", "fixed_verification_failure")
                    print(json.dumps({"status": "unavailable", "code": error.code}), flush=True)
                    return 1
                return 0
            with patch.object(evidence, "publish_file", side_effect=OSError("synthetic before-copy fault")):
                receipt = importer.settle(context, UUID(case_id), key, identity, fingerprint, 2,
                                          imports.parse_capture(None), None, parsed)
            require(receipt.status == "pending", "pending_admission")
            return 0
        if mode == "crash":
            publish = evidence.publish_file
            def after_first(*args, **kwargs):
                if publish(*args, **kwargs):
                    os._exit(73)
                return False
            with patch.object(evidence, "publish_file", side_effect=after_first):
                imports.complete_import(engine, active, context.principal_id, UUID(case_id), key, context=context)
            return 1
        raise ValueError("Unsupported synthetic child")
    finally:
        engine.dispose()


def proof():
    settings = configured()
    receipt = Path(os.environ["OMNIFORGE_APP_PROOF_RECEIPT"])
    require(receipt.is_absolute() and receipt.resolve() == receipt and not receipt.exists(), "new_receipt_required")
    receipt.mkdir(mode=0o700)
    port = int(os.environ["OMNIFORGE_APP_PROOF_PORT"])
    require(1024 <= port <= 65535, "server_port")
    engine = engine_for(settings)
    try:
        root = settings.artifact_root
        require(not settings.imports.exists() and not (root / BUDGET).exists(), "new_installation_required")
        for directory in (root / "staging", root / "blobs"):
            require(not any(directory.iterdir()), "empty_artifact_root")
        # Main preprovisions a dedicated non-superuser owner and schema0009,
        # explicitly GRANT EXECUTE ON FUNCTION pg_control_system() to that role.
        with engine.begin() as conn:
            before = snapshot(conn)
            require(not any(before.values()), "fresh_application_database")
            schema = schema_projection(conn)
            principal, case_id = uuid4(), uuid4()
            conn.execute(text("INSERT INTO principals(id,label,token_hash) VALUES(:p,'managed synthetic',:h)"),
                         {"p": principal, "h": hashlib.sha256(TOKEN.encode()).hexdigest()})
            conn.execute(text("INSERT INTO cases(id,revision,title,objective,policy_profile_ref) VALUES(:c,1,'managed synthetic','','local')"), {"c": case_id})
            conn.execute(text("INSERT INTO case_grants(principal_id,case_id,can_write) VALUES(:p,:c,true)"), {"p": principal, "c": case_id})
            sentinel_case, artifact_id, association_id = uuid4(), uuid4(), uuid4()
            retained = b"retained synthetic application baseline"
            retained_hash = hashlib.sha256(retained).hexdigest()
            retained_stage = str(uuid4()) + ".stage"
            conn.execute(text("INSERT INTO cases(id,revision,title,objective,policy_profile_ref) VALUES(:c,1,'retained baseline','','local')"), {"c": sentinel_case})
            conn.execute(text("INSERT INTO artifacts(id,sha256,bytes) VALUES(:id,:sha,:bytes)"),
                         {"id": artifact_id, "sha": retained_hash, "bytes": len(retained)})
            conn.execute(text("""INSERT INTO artifact_associations(id,case_id,artifact_id,source_id,original_name,media_type,publication_status,stage_name)
                VALUES(:id,:case,:artifact,:source,'baseline.txt','text/plain','committed',:stage)"""),
                {"id": association_id, "case": sentinel_case, "artifact": artifact_id, "source": uuid4(), "stage": retained_stage})
            baseline = snapshot(conn)
            own_case_hash = conn.execute(text("SELECT md5(row_to_json(t)::text) FROM cases t WHERE id=:c"), {"c": case_id}).scalar_one()
        (root / "staging" / retained_stage).write_bytes(retained)
        (root / "blobs" / retained_hash).write_bytes(retained)
        run_child(receipt, "setup", ["infra.core.import_setup", "init"])
        active = ApplicationActivation.load(settings)
        original_manifest = settings.imports.read_bytes()
        original_grant = (root / "import-v1-capacity" / "01.grant").read_bytes()
        route = f"/api/v1/cases/{case_id}/imports?logical_name=source.csv&expected_revision="
        with server(receipt, "normal", port):
            status, body = http(port, route + "1&" + urlencode({"captured_at": CAPTURE}), data=CSV, key="first")
            require(status == 201, "normal_import")
            first = json.loads(body)
            require(first["admitted_case_revision"] == 2, "first_revision")
            require(first["original"]["captured_at_original"] == CAPTURE and first["original"]["captured_at_offset"] == "+05:30", "capture_lexeme_offset")
            require(datetime.fromisoformat(first["original"]["captured_at"].replace("Z", "+00:00")) ==
                    datetime.fromisoformat(CAPTURE).astimezone(timezone.utc), "capture_utc")
            for role in ("original", "extracted"):
                member = first[role]
                status, content = http(port, f"/api/v1/artifacts/{member['id']}/ranges?start_byte=0&end_byte={member['bytes']}")
                require(status == 200 and content == (CSV if role == "original" else EXTRACTED)
                        and len(content) == member["bytes"] and hashlib.sha256(content).hexdigest() == member["sha256"], "first_range")
        run_child(receipt, "pending", [MODULE, "pending", str(principal), str(case_id), "interrupted"])
        run_child(receipt, "first-rename", [MODULE, "crash", str(principal), str(case_id), "interrupted"], expected=73)
        with engine.begin() as conn:
            active.check_connection(conn)
            row = imports.journal_row(conn, imports.operation_key(principal, case_id, "interrupted"), locked=False)
            group = imports.read_envelope(row, active, case_id, slots=active.slots(conn))
            require(group.receipt.status == "pending", "pending_before_restart")
            imports.check_members(conn, group)
            require(sum((root / "blobs" / member.sha256).exists() for member in group.members) == 1, "one_rename")
            observed = {"status": "pending", "final_members": 1,
                        "association_statuses": [imports.evidence.association(conn, member.association_id)["publication_status"] for member in group.members]}
            require(observed["association_statuses"] == ["pending", "pending"], "both_pending")
            (receipt / "before-restart.json").write_text(json.dumps(observed), encoding="utf-8")
            print(json.dumps({"checkpoint": "before-restart", **observed}), flush=True)
        recovery_input = json.dumps({"token": TOKEN, "key": "interrupted"}).encode()
        with server(receipt, "restarted", port):
            for member in group.members:
                status, _ = http(port, f"/api/v1/artifacts/{member.association_id}/ranges?start_byte=0&end_byte={member.bytes}")
                require(status == 503, "restart_does_not_auto_publish")
            for action in ("revoke", "rotate"):
                before_denial = protected_state(engine, active, principal, case_id, "interrupted")
                with engine.begin() as conn:
                    if action == "revoke":
                        conn.execute(text("UPDATE case_grants SET can_write=false WHERE principal_id=:p"), {"p": principal})
                    else:
                        conn.execute(text("UPDATE principals SET token_hash=:h WHERE id=:p"), {"p": principal, "h": "f" * 64})
                denied = run_child(receipt, action, ["infra.core.import_recover", "--case", str(case_id), "--input-stdin"], data=recovery_input, expected=1)
                require(json.loads(denied.stdout) == {"status": "unavailable", "code":
                    "grant_required" if action == "revoke" else "authentication_required"}, "recovery_denied_without_receipt")
                after_denial = protected_state(engine, active, principal, case_id, "interrupted")
                require(before_denial == after_denial, "denied_recovery_preserves_exact_state")
                (receipt / f"{action}-state.json").write_text(json.dumps({"before": before_denial, "after": after_denial}, sort_keys=True), encoding="utf-8")
                with engine.begin() as conn:
                    conn.execute(text("UPDATE case_grants SET can_write=true WHERE principal_id=:p"), {"p": principal})
                    conn.execute(text("UPDATE principals SET token_hash=:h WHERE id=:p"), {"p": principal, "h": hashlib.sha256(TOKEN.encode()).hexdigest()})
                    require(imports.journal_row(conn, imports.operation_key(principal, case_id, "interrupted"), locked=False)["status"] == 202, "denial_retains_pending")
            before_verification = protected_state(engine, active, principal, case_id, "interrupted")
            failed = run_child(receipt, "post-read-verification", [MODULE, "verification-failure", str(principal), str(case_id), "interrupted"], expected=1)
            require(json.loads(failed.stdout) == {"status": "unavailable", "code": "import_recheck_unavailable"}, "verification_no_receipt")
            authority = json.loads((receipt / "authority-after-lookup.json").read_text(encoding="utf-8"))
            require(authority == [{"action": action, "receipt_read_pending": True, "mutation_committed": True,
                "denied_status": status, "state_unchanged": True} for action, status in (("revoke", 403), ("rotate", 401))],
                "authority_recheck_after_real_mutation")
            after_verification = protected_state(engine, active, principal, case_id, "interrupted")
            require(before_verification == after_verification, "post_read_failure_preserves_state")
            (receipt / "post-read-verification-state.json").write_text(json.dumps({"before": before_verification, "after": after_verification}, sort_keys=True), encoding="utf-8")
            result = run_child(receipt, "recover", ["infra.core.import_recover", "--case", str(case_id), "--input-stdin"], data=recovery_input)
            require(json.loads(result.stdout)["status"] == "committed", "normal_cli_committed")
            interrupted = INTERRUPTED
            require(http(port, route + "2", data=interrupted, key="interrupted")[0] == 201, "exact_replay")
            for member in group.members:
                status, content = http(port, f"/api/v1/artifacts/{member.association_id}/ranges?start_byte=0&end_byte={member.bytes}")
                expected = INTERRUPTED if member.role == "original" else INTERRUPTED_EXTRACTED
                require(status == 200 and content == expected and len(content) == member.bytes
                        and hashlib.sha256(content).hexdigest() == member.sha256, "recovered_range")
            with engine.begin() as conn:
                active.check_connection(conn)
                slots = active.slots(conn)
                for slot in slots:
                    if not (root / BUDGET / slot).exists():
                        (root / BUDGET / slot).mkdir(mode=0o700)
                imports.sync_directory(root / BUDGET)
            before_full = protected_state(engine, active, principal, case_id, "full")
            status, body = http(port, route + "3", data=CSV, key="full")
            require(status == 503 and json.loads(body)["code"] == "import_application_budget_exhausted", "full_budget")
            after_full = protected_state(engine, active, principal, case_id, "full")
            require(before_full == after_full and before_full["journal"] is None and before_full["case_revision"] == 3, "full_budget_no_mutation")
            (receipt / "full-budget-state.json").write_text(json.dumps({"before": before_full, "after": after_full}, sort_keys=True), encoding="utf-8")
            run_child(receipt, "extend", ["infra.core.import_setup", "extend"])
            require(settings.imports.read_bytes() == original_manifest, "immutable_manifest")
            require((root / "import-v1-capacity" / "01.grant").read_bytes() == original_grant, "original_grant_immutable")
            require(http(port, route + "3", data=CSV, key="next-block")[0] == 201, "extended_admission")
            require(http(port, route + "2", data=interrupted, key="interrupted")[0] == 201, "old_replay_after_extension")
        with engine.begin() as conn:
            active.check_connection(conn)
            after = snapshot(conn)
            # The synthetic case revision is the only seeded baseline row allowed
            # to change; principal/grant restoration must preserve all other rows.
            require(all(not (rows - after[name]) for name, rows in baseline.items() if name != "cases"), "baseline_rows")
            original_cases = baseline["cases"].copy()
            original_cases[own_case_hash] -= 1
            require(not (original_cases - after["cases"]), "retained_case_preserved")
            require(schema_projection(conn) == schema, "schema_preserved")
            require(len(tuple((root / BUDGET).iterdir())) == 17, "charged_reservations")
            require(conn.execute(text("SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND pid<>pg_backend_pid() AND usename=current_user")).scalar_one() == 0, "other_sessions")
            require(conn.execute(text("SELECT revision FROM cases WHERE id=:c"), {"c": case_id}).scalar_one() == 4, "case_revision")
        require(engine.pool.checkedout() == 0, "pool_settled")
        require((root / "staging" / retained_stage).read_bytes() == retained and
                (root / "blobs" / retained_hash).read_bytes() == retained, "retained_files_preserved")
        print(json.dumps({"status": "passed", "normal_admissions": 3, "charged_slots": 17}), flush=True)
        return 0
    finally:
        engine.dispose()


if __name__ == "__main__":
    raise SystemExit(child(*sys.argv[1:]) if len(sys.argv) > 1 else proof())
