"""Prepared, opt-in Lab-17 same-host/live-parent profile. Never runs on import.

Main owns execution in a separate no-network/no-credential OS enclosure. Python
audit checks are additional tripwires, not that enclosure or a hostile-code VM.
"""
import hashlib
import json
import math
import multiprocessing
from pathlib import Path
import shutil
import sqlite3
import sys
import tempfile
import time
from uuid import UUID, uuid4


PINS = {
    "services/api/providers/settled_round_restart.py": "610900e08918708dafcf361b2f968273940cf842810fab7f7207ee19463fbe8e",
    "services/api/providers/answer.py": "1eb2a1fcb0cfb27f39b4398e54bfe5d5129f08acaadf7eddbb0540b481766f3b",
    "services/api/providers/settled_investigator_checkpoint.py": "c007997a1366002de1ba0adfc3c165c43b3fc547c0ab161f094ef8f223c917ba",
    "infra/investigation/settled_checkpoint_store.py": "5ddb0bd8551da2d10a788300e5fc8eef7eee7c2ffba2043034c2487df12e2354",
}
RAW = (b"asset=lab-17\nmode=observe\nalert=threshold\n", b"asset=lab-17\nmode=unconfirmed\n")
LIMIT = 65536


class Settlement:
    """Caller-retained exact resources and first failure; no automatic cleanup."""
    def __init__(self):
        self.first = None
        self.failures = []
        self.pending = []

    def remember(self, error):
        if self.first is None:
            self.first = error
        self.failures.append(error)

    def keep(self, kind, resource):
        if not any(item is resource for _, item in self.pending):
            self.pending.append((kind, resource))

    def resolved(self, resource):
        self.pending[:] = [(kind, item) for kind, item in self.pending if item is not resource]

    def attempt(self, action):
        try:
            return True, action()
        except BaseException as error:
            self.remember(error)
        return False, None

    def raise_first(self):
        if self.first is not None:
            raise self.first


class _Workspace:
    def __init__(self):
        # No GC/finalizer deletion: an unresolved child must retain this data.
        self.root = Path(tempfile.mkdtemp(prefix="omniforge-Lab17-process-")).resolve()

    def cleanup(self):
        _check(not self.root.is_symlink() and self.root.resolve() == self.root)
        _check(self.root.name.startswith("omniforge-Lab17-process-"))
        if self.root.exists():
            shutil.rmtree(self.root)
        _check(not self.root.exists())


def _settle_child(settlement, checkpoints, connection, pipe):
    for kind, resource in (("store", checkpoints), ("sqlite", connection), ("pipe", pipe)):
        if resource is not None:
            settlement.keep(kind, resource)
            ok, _ = settlement.attempt(resource.close)
            if ok:
                settlement.resolved(resource)


def _settle_parent(settlement, pipes, children, workspace, receipts, outputs, probe=None, uncertain_start=()):
    for pipe in pipes:
        settlement.keep("pipe", pipe)
        ok, _ = settlement.attempt(pipe.close)
        if ok:
            settlement.resolved(pipe)
    safe_directory = True
    for process in children:
        settlement.keep("process", process)
        pid_ok, pid = settlement.attempt(lambda: process.pid)
        stopped = pid_ok and pid is None and not any(item is process for item in uncertain_start)
        if not stopped:
            alive_ok, alive = settlement.attempt(process.is_alive)
            if not alive_ok or alive is not False:
                settlement.attempt(process.terminate)
            joined, _ = settlement.attempt(lambda: process.join(2))
            alive_ok, alive = settlement.attempt(process.is_alive)
            if not joined or not alive_ok or alive is not False:
                settlement.attempt(process.kill)
                joined, _ = settlement.attempt(lambda: process.join(2))
                alive_ok, alive = settlement.attempt(process.is_alive)
            stopped = joined and alive_ok and alive is False
        if stopped:
            ok, _ = settlement.attempt(process.close)
            if ok:
                settlement.resolved(process)
        else:
            safe_directory = False
            settlement.remember(RuntimeError("Owned child settlement remains unresolved."))
    if probe is not None:
        settlement.keep("sqlite", probe)
        ok, _ = settlement.attempt(probe.close)
        if ok:
            settlement.resolved(probe)
        else:
            safe_directory = False
    settlement.keep("workspace", workspace)
    if safe_directory:
        # Independent attempts: a failed container clear cannot skip directory
        # settlement, and a directory failure retains its exact owning object.
        for kind, container in (("receipts", receipts), ("outputs", outputs)):
            settlement.keep(kind, container)
            ok, _ = settlement.attempt(container.clear)
            if ok:
                settlement.resolved(container)
        ok, _ = settlement.attempt(workspace.cleanup)
        if ok:
            settlement.resolved(workspace)
    else:
        settlement.keep("receipts", receipts)
        settlement.keep("outputs", outputs)


def _check(value):
    if value is not True:
        raise ValueError("Synthetic process profile refused.")


def _pack(value):
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")
    _check(len(raw) <= LIMIT)
    return raw


def _recv(pipe):
    raw = pipe.recv_bytes(LIMIT)
    def pairs(items):
        out = {}
        for key, value in items:
            _check(key not in out)
            out[key] = value
        return out
    def reject(value):
        raise ValueError("Synthetic process profile refused.")
    value = json.loads(raw, object_pairs_hook=pairs, parse_constant=reject)
    _check(type(value) is dict and _pack(value) == raw)
    return value


def _pins():
    root = Path(__file__).resolve().parents[3]
    for relative, expected in PINS.items():
        _check(hashlib.sha256((root / relative).read_bytes()).hexdigest() == expected)


def _enclose(root):
    # Imports have completed before installing this hook. It does not grant
    # permission to read credentials: only the explicit fake port is used below.
    root = root.resolve()
    def audit(event, args):
        if event.startswith(("socket.", "subprocess.", "ctypes.")) or event in (
                "os.system", "os.posix_spawn", "os.spawn", "os.exec", "os.fork"):
            raise RuntimeError("Synthetic enclosure refused.")
        if event == "sqlite3.connect":
            _check(Path(args[0]).resolve() == root / "checkpoint.sqlite")
        if event == "open" and isinstance(args[0], (str, bytes)):
            mode, flags = args[1:3]
            writes = isinstance(mode, str) and any(char in mode for char in "wax+")
            writes = writes or isinstance(flags, int) and flags & (1 | 2 | 64 | 512 | 1024) != 0
            if writes:
                _check(Path(args[0]).resolve().is_relative_to(root))
    sys.addaudithook(audit)


def _expected_binding(config):
    from adapters.models.contracts import Budget
    from services.api.providers.evidence_search import SelectedEvidence
    from services.api.providers.settled_investigator_checkpoint import InvestigatorCheckpointBinding, binding_digest
    selection = tuple(SelectedEvidence(UUID(int=201+i), 1, hashlib.sha256(raw).hexdigest(), len(raw))
                      for i, raw in enumerate(RAW))
    budget = Budget(calls=3, input_tokens=100000, output_tokens=1536, wall_seconds=30, tool_bytes=65564)
    return binding_digest(InvestigatorCheckpointBinding(UUID(config["operation"]), UUID(config["principal"]),
        UUID(config["case"]), 1, selection, UUID(int=401), 1, budget, config["start_ms"], config["start_ms"]+30000,
        "1"*64, "2"*64, "3"*64, "4"*64))


def _child(mode, directory, config_bytes, pipe, settlement):
    # Fixed spawn target only; no shell, caller code, pickle messages or CLI.
    connection = checkpoints = None
    try:
        _check(mode in ("cut", "resume"))
        sys.dont_write_bytecode = True
        _pins()
        from adapters.models.contracts import Budget, Location, Profile, ReadOnlyContext
        from adapters.models.mock import ScriptedMock
        from adapters.secrets.store import CredentialRef, SecretValue
        from infra.investigation.settled_checkpoint_store import SettledCheckpointStore
        from packages.contracts.investigation.exact_search import Snapshot, SuppliedEvidence, search
        from services.api.providers.answer import CaseEvidenceSearch
        from services.api.providers.evidence_search import SelectedEvidence, bind_evidence_search
        from services.api.providers.settled_investigator_checkpoint import InvestigatorCheckpointBinding, binding_digest, receipt_digest
        from services.api.providers import settled_round_restart as restart
        from services.api.streams import PrincipalContext
        config = json.loads(config_bytes)
        root = Path(directory).resolve()
        _enclose(root)
        count = 0
        def rpc(kind, **body):
            nonlocal count
            count += 1
            _check(count <= 256)
            pipe.send_bytes(_pack({"kind": kind, **body}))
            _check(pipe.poll(3))
            reply = _recv(pipe)
            _check(reply.get("ok") is True)
            return reply
        case, operation = UUID(config["case"]), UUID(config["operation"])
        principal = PrincipalContext(UUID(config["principal"]), "e"*64)
        locations = tuple(Location(id=UUID(int=101+i), association_id=UUID(int=201+i), artifact_id=UUID(int=301+i),
            sha256=hashlib.sha256(raw).hexdigest(), start_byte=13, end_byte=end)
            for i, (raw, end) in enumerate(zip(RAW, (25, 29))))
        selection = tuple(SelectedEvidence(loc.association_id, 1, loc.sha256, len(raw)) for loc, raw in zip(locations, RAW))
        budget = Budget(calls=3, input_tokens=100000, output_tokens=1536, wall_seconds=30, tool_bytes=65564)
        profile = Profile(UUID(int=401), 1, "https://api.deepseek.com/chat/completions", "synthetic-Lab17",
            CredentialRef("wincred:omniforge:test:00000000-0000-4000-8000-000000000017"))
        binding = InvestigatorCheckpointBinding(operation, principal.principal_id, case, 1, selection, profile.id, 1,
            budget, config["start_ms"], config["start_ms"]+30000, "1"*64, "2"*64, "3"*64, "4"*64)
        def clock():
            before = time.monotonic()
            reply = rpc("clock", before=before, implementation=time.get_clock_info("monotonic").implementation)
            after = time.monotonic()
            _check(reply["domain"] == config["domain"] and before <= reply["now"] <= after)
            return restart.ClockObservation(reply["domain"], reply["now"])
        def authority(candidate, scope):
            _check(candidate == principal and binding_digest(scope) == binding_digest(binding))
            return rpc("authority", binding=binding_digest(scope))["allowed"] is True
        reads = []
        def read(association, digest, start, end):
            i = next(i for i, loc in enumerate(locations) if loc.association_id == association)
            loc = locations[i]
            _check((digest, start, end) == (loc.sha256, loc.start_byte, loc.end_byte))
            _check(mode == "cut")
            raw = RAW[i][start:end]
            rpc("read", index=i, round=transport.calls, call_id="read-"+str(i), digest=hashlib.sha256(raw).hexdigest())
            reads.append(i)
            return raw
        context = ReadOnlyContext(case, "supplied-Lab17-v1", "Compare supplied mode observations; keep uncertainty",
            locations, read, lambda candidate: candidate == profile, lambda: False)
        snapshot = Snapshot(str(case), tuple(SuppliedEvidence(str(case), str(loc.association_id), 1,
            loc.sha256, len(raw), raw) for loc, raw in zip(locations, RAW)))
        search_port = CaseEvidenceSearch(case, bind_evidence_search(case, selection,
            authorize=lambda: authority(principal, binding), search_selected=lambda query, **kw: search(snapshot, query, **kw)))
        def call(identifier, name, arguments):
            return {"id": identifier, "type": "function", "function": {"name": name, "arguments": json.dumps(arguments)}}
        def response(calls, tokens):
            return {"usage": {"prompt_tokens": tokens, "completion_tokens": tokens//2}, "choices": [{
                "finish_reason": "tool_calls", "message": {"role": "assistant", "content": None, "tool_calls": calls}}]}
        final_answer = {"observations": [{"text": "Supplied mode observations differ; unverified", "coverage": "partial", "citations": [
            {"location_id": str(loc.id), "expected_sha256": loc.sha256} for loc in locations]}], "claims": [],
            "outcome": "answered", "reason": "Synthetic supplied evidence only; configuration remains uncertain"}
        trace = [response([call("search-1", "search_case", {"query": "mode", "limit": 2})], 10),
            response([call("read-"+str(i), "read_evidence_range", {"location_id": str(loc.id),
                "expected_sha256": loc.sha256, "start_byte": loc.start_byte, "end_byte": loc.end_byte})
                for i, loc in enumerate(locations)], 20)] if mode == "cut" else [{
                    "usage": {"prompt_tokens": 30, "completion_tokens": 15}, "choices": [{"finish_reason": "stop",
                    "message": {"role": "assistant", "content": json.dumps(final_answer)}}]}]
        class Transport:
            def __init__(self):
                self.mock, self.calls = ScriptedMock(trace), 0
            def complete(self, profile, secret, payload, timeout):
                rpc("dispatch", round=self.calls+1+(2 if mode == "resume" else 0))
                self.calls += 1
                return self.mock.complete(profile, secret, payload, timeout)
        class FakeSecrets:
            def get(self, reference):
                _check(reference == profile.credential_ref)
                return SecretValue(b"unused-synthetic-Lab17")
        transport = Transport()
        def receipts(query):
            reply = rpc("receipts", operation=str(query.operation_id), step=query.step)
            return tuple(restart.VerifiedReadReceipt(operation, row["round"], row["call_id"], 1,
                locations[row["index"]], row["digest"]) for row in reply["rows"])
        connection = sqlite3.connect(root / "checkpoint.sqlite")
        checkpoints = SettledCheckpointStore(connection)
        ports = dict(current_authority=authority, clock_observer=clock, store=FakeSecrets(), transport=transport,
                     evidence_search=search_port)
        if mode == "cut":
            owned = restart.start_owned_round(binding, clock_observer=clock)
            for _ in range(2):
                _check(restart.advance_owned_round(owned, principal, binding, context, profile, budget, **ports).result is None)
            receipt, query = restart.record_owned_round(checkpoints, owned, principal, binding, context, profile, budget,
                checkpoint_id=UUID(config["checkpoint"]), state_reference=UUID(config["reference"]), generation=1,
                current_authority=authority, clock_observer=clock, read_receipts=receipts, evidence_search=search_port)
            _check(receipt.usage.calls == 2 and receipt.usage.tool_bytes == 65564 and reads == [0, 1])
            summary = {"receipt": receipt_digest(receipt), "calls": 2, "outputs": 0}
        else:
            # Exact pinned private loader validates the shipped ledger envelope,
            # hashes and body; no invented pickle/receipt decoder or new schema.
            receipt, query, _, _, consumed = checkpoints._load(UUID(config["checkpoint"]))
            _check(consumed == 0 and receipt_digest(receipt) == rpc("cut_proof")["receipt"])
            resumed = restart.consume_and_advance(checkpoints, query, receipt, principal, binding, context, profile, budget,
                read_receipts=receipts, **ports)
            result = resumed.result
            _check(resumed.round.state.started == config["start_ms"]/1000)
            _check(result.error is None and result.answer.model_dump(mode="json") == final_answer)
            _check((result.usage.calls, result.usage.input_tokens.value, result.usage.output_tokens.value,
                    result.usage.tool_bytes) == (3, 60, 30, 65564))
            for key in ("reserved_input", "reserved_output", "charged_input", "charged_output"):
                _check(getattr(result.usage, key) >= getattr(receipt.usage, key))
            before = transport.calls
            refused = False
            try:
                restart.consume_and_advance(checkpoints, query, receipt, principal, binding, context, profile, budget,
                    read_receipts=receipts, **ports)
            except restart.RoundRestartError:
                refused = True
            _check(refused and before == transport.calls == 1 and not reads)
            _check(connection.execute("SELECT consumed FROM checkpoints").fetchall() == [(1,)])
            summary = {"calls": 3, "outputs": 1, "consumed_control": True, "answer": final_answer}
        checkpoints.close()
        checkpoints = None
        connection.close()
        connection = None
        rpc("done", **summary, closed=True)
    except BaseException as error:
        settlement.remember(error)
        # Fixed channel only; no exception/secret/config repr crosses processes.
        settlement.attempt(lambda: pipe.send_bytes(_pack({"kind": "failed"})))
    finally:
        _settle_child(settlement, checkpoints, connection, pipe)
    settlement.raise_first()


def _child_entry(mode, directory, config_bytes, pipe):
    settlement = Settlement()
    try:
        _child(mode, directory, config_bytes, pipe, settlement)
    except BaseException:
        # Original failure and exact unresolved handles remain in settlement
        # until this disposable process exits. Only fixed exit status crosses
        # the boundary; no diagnostic traceback is printed by multiprocessing.
        raise SystemExit(1)


def run_profile(*, release, settlement):
    """Explicit later Main release only; no CLI, env/config or default execution.

    Caller must separately attest an actual inherited OS network/credential
    enclosure. A Python audit hook alone never satisfies this release gate.
    """
    _check(type(settlement) is Settlement and settlement.first is None and not settlement.pending)
    _check(type(release) is dict and release == {"dedicated_disposable_host": True,
        "os_network_denied": True, "credential_access_denied": True, "main_release": True})
    _pins()
    info = time.get_clock_info("monotonic")
    _check(info.monotonic is True and info.adjustable is False and sys.platform in ("win32", "linux"))
    config = {name: str(uuid4()) for name in ("case", "operation", "principal", "checkpoint", "reference")}
    config.update(start_ms=math.floor(time.monotonic())*1000,
                  domain=hashlib.sha256(uuid4().bytes + uuid4().bytes).hexdigest())
    deadline = config["start_ms"]/1000 + 28  # Leave bounded cleanup before original 30-second deadline.
    expected_binding = _expected_binding(config)
    dispatches, receipts, outputs = [], [], []
    cut_receipt = None
    context = multiprocessing.get_context("spawn")
    workspace = _Workspace()
    root = workspace.root
    children, pipes, uncertain_start = [], [], []
    probe = None
    try:
        for mode in ("cut", "resume"):
            parent, child = context.Pipe(duplex=True)
            pipes.extend((parent, child))
            process = context.Process(target=_child_entry, args=(mode, str(root), _pack(config), child), daemon=False)
            children.append(process)
            uncertain_start.append(process)
            process.start()
            uncertain_start.remove(process)
            child.close()
            done = False
            for _ in range(256):
                _check(time.monotonic() < deadline and parent.poll(min(3, max(0, deadline-time.monotonic()))))
                message = _recv(parent)
                kind = message["kind"]
                reply = {"ok": True}
                if kind == "clock":
                    now = time.monotonic()
                    _check(message["implementation"] == info.implementation and 0 <= now-message["before"] <= 3)
                    reply.update(domain=config["domain"], now=now)
                elif kind == "authority":
                    _check(message["binding"] == expected_binding)
                    reply["allowed"] = time.monotonic() < deadline
                elif kind == "dispatch":
                    _check(message["round"] == len(dispatches)+1 and len(dispatches) < 3)
                    dispatches.append(message["round"])
                elif kind == "read":
                    i = len(receipts)
                    _check(mode == "cut" and i < 2 and message["index"] == i and message["round"] == 2
                        and message["call_id"] == "read-"+str(i)
                        and message["digest"] == hashlib.sha256(RAW[i][13:(25,29)[i]]).hexdigest())
                    receipts.append({key: message[key] for key in ("index", "round", "call_id", "digest")})
                elif kind == "receipts":
                    _check(message["operation"] == config["operation"] and message["step"] == 2 and len(receipts) == 2)
                    reply["rows"] = receipts
                elif kind == "cut_proof":
                    _check(mode == "resume" and cut_receipt is not None)
                    reply["receipt"] = cut_receipt
                elif kind == "done":
                    _check(message["closed"] is True)
                    if mode == "cut":
                        _check(message["outputs"] == 0 and message["calls"] == 2 and dispatches == [1,2])
                        cut_receipt = message["receipt"]
                    else:
                        _check(message["outputs"] == 1 and message["calls"] == 3 and message["consumed_control"] is True)
                        outputs.append(message["answer"])
                    done = True
                else:
                    raise ValueError("Synthetic process profile refused.")
                parent.send_bytes(_pack(reply))
                if done:
                    break
            _check(done)
            process.join(2)
            _check(not process.is_alive() and process.exitcode == 0)
            parent.close()
        _check(dispatches == [1,2,3] and len(outputs) == 1 and len(receipts) == 2)
        # Reopen/query/rename after children close and full directory removal are
        # physical observations, not a general proof of arbitrary handle absence.
        database = root / "checkpoint.sqlite"
        probe = sqlite3.connect(database)
        _check(probe.execute("SELECT consumed FROM checkpoints").fetchall() == [(1,)])
        probe.close()
        probe = None
        moved = root / "closed.sqlite"
        database.rename(moved)
        moved.rename(database)
        result = {"scope": "same-host-live-parent-only", "dispatches": 3, "reads": 2,
                  "outputs": 1, "consumed_control": True}
    except BaseException as error:
        settlement.remember(error)
    finally:
        _settle_parent(settlement, pipes, children, workspace, receipts, outputs, probe, uncertain_start)
    settlement.raise_first()
    result["physical_cleanup"] = True
    return result


def check_cleanup_with_fakes():
    """Five targeted cleanup regressions; no process, SQLite, file or network I/O."""
    log = []
    class Handle:
        def __init__(self, name, error=None):
            self.name, self.error = name, error
        def close(self):
            log.append(self.name+".close")
            if self.error is not None:
                raise self.error
    class Process(Handle):
        pid = 17
        def __init__(self, name, stuck=False, close_error=None):
            super().__init__(name, close_error)
            self.alive, self.stuck = True, stuck
        def is_alive(self):
            log.append(self.name+".alive")
            return self.alive
        def terminate(self):
            log.append(self.name+".terminate")
            if self.stuck:
                raise KeyboardInterrupt("synthetic terminate")
            self.alive = False
        def join(self, timeout):
            _check(timeout == 2)
            log.append(self.name+".join")
        def kill(self):
            log.append(self.name+".kill")
            if self.stuck:
                raise RuntimeError("synthetic kill")
            self.alive = False
    class Workspace:
        def __init__(self, error=None):
            self.error, self.cleaned = error, False
        def cleanup(self):
            log.append("workspace.cleanup")
            if self.error is not None:
                raise self.error
            self.cleaned = True
    # An early pipe failure does not skip the later pipe, either process,
    # SQLite probe or directory. Failed exact handles remain caller-owned.
    first = ValueError("synthetic pipe")
    bad_pipe, good_pipe = Handle("bad-pipe", first), Handle("good-pipe")
    p1, p2 = Process("p1", close_error=RuntimeError("synthetic close")), Process("p2")
    workspace, probe, ledger = Workspace(), Handle("probe"), Settlement()
    receipts, outputs = [1], [2]
    _settle_parent(ledger, [bad_pipe, good_pipe], [p1, p2], workspace, receipts, outputs, probe)
    _check(ledger.first is first and workspace.cleaned and not receipts and not outputs)
    _check(all(item in log for item in ("good-pipe.close", "p1.join", "p2.terminate", "p2.join", "p2.close", "probe.close", "workspace.cleanup")))
    _check(any(item is bad_pipe for _, item in ledger.pending) and any(item is p1 for _, item in ledger.pending))
    # A primary control failure survives cleanup failures by identity; a possibly
    # live child retains exact directory/data while later owned children settle.
    log.clear()
    control, ledger = KeyboardInterrupt("synthetic primary"), Settlement()
    ledger.remember(control)
    stuck, other, workspace = Process("stuck", stuck=True), Process("other"), Workspace()
    receipts, outputs = [1], [2]
    _settle_parent(ledger, [Handle("pipe")], [stuck, other], workspace, receipts, outputs)
    _check(ledger.first is control and not workspace.cleaned and receipts == [1] and outputs == [2])
    _check(all(item in log for item in ("stuck.terminate", "stuck.join", "stuck.kill", "other.terminate", "other.join", "other.close")))
    _check(any(item is stuck for _, item in ledger.pending) and any(item is workspace for _, item in ledger.pending))
    try:
        ledger.raise_first()
    except KeyboardInterrupt as error:
        _check(error is control)
    else:
        raise AssertionError("Control failure lost.")
    # Child store/SQLite errors cannot suppress later exact handle settlement.
    log.clear()
    first, ledger = RuntimeError("synthetic store"), Settlement()
    store, connection, pipe = Handle("store", first), Handle("sqlite", KeyboardInterrupt("synthetic sqlite")), Handle("child-pipe")
    _settle_child(ledger, store, connection, pipe)
    _check(ledger.first is first and log == ["store.close", "sqlite.close", "child-pipe.close"])
    _check(len(ledger.pending) == 2 and ledger.pending[0][1] is store and ledger.pending[1][1] is connection)
    # Directory failure is independent and preserves its exact owner, after all
    # already-owned handles have been attempted. No real path is ever supplied.
    log.clear()
    first, ledger = OSError("synthetic directory"), Settlement()
    workspace = Workspace(first)
    _settle_parent(ledger, [Handle("pipe")], [Process("last")], workspace, [], [])
    _check(ledger.first is first and ledger.pending == [("workspace", workspace)])
    _check(log[-1] == "workspace.cleanup" and "last.close" in log)
    # Interrupted start with no observable PID is not proof that no child was
    # created. Attempt later settlement, but retain the exact owner and workspace.
    class UnknownStart(Process):
        pid = None
        def join(self, timeout):
            log.append(self.name+".join")
            raise RuntimeError("synthetic unknown start")
    log.clear()
    ledger, workspace = Settlement(), Workspace()
    unknown = UnknownStart("unknown")
    _settle_parent(ledger, [], [unknown], workspace, [1], [2], uncertain_start=[unknown])
    _check(not workspace.cleaned and ledger.first is not None)
    _check(any(item is unknown for _, item in ledger.pending) and any(item is workspace for _, item in ledger.pending))
    _check(log.count("unknown.join") == 2 and "unknown.kill" in log)
    return {"fake_cleanup_cases": 5, "actual_resources_executed": False}
