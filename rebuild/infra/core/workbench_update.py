"""Explicit offline readiness decisions. No install, migration, launch or cutover."""
from contextlib import contextmanager, ExitStack
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from hashlib import sha256
import os
from pathlib import Path
from uuid import uuid4

from infra.core import install_profile as profile, migrate, workbench_backup as recovery
from infra.core import workbench_backup_db as stores, workbench_backup_stream as stream
from infra.core.install_profile import need

PROOF = "workbench-candidate.proof"
_SCOPE = b"OmniForge-Workbench-Candidate-v1\n"
_MAX_EXE = 1 << 30


@dataclass(frozen=True)
class Build:
    """Independent release manifest pins. Sequence is monotonic within this edition."""
    sequence: int
    sha256: str
    schema: str = stores.SCHEMA
    edition: str = recovery.EDITION


@dataclass(frozen=True)
class Archive:
    path: Path
    sha256: str


@dataclass(frozen=True)
class _Evidence:
    binding: str


@contextmanager
def _redacted():
    try:
        yield
    except profile.ProfileError:
        raise
    except Exception:
        raise profile.ProfileError("update_unconfirmed") from None


def _pin(build):
    need(type(build) is Build and type(build.sequence) is int and 0 < build.sequence <= 2147483647
         and type(build.sha256) is str and recovery._HEX.fullmatch(build.sha256)
         and build.edition == recovery.EDITION and build.schema == stores.SCHEMA == migrate.GROUP5,
         "unsupported_build")


def _archive_pin(archive):
    need(type(archive) is Archive and type(archive.sha256) is str and recovery._HEX.fullmatch(archive.sha256),
         "invalid_archive")
    recovery._local(archive.path)


def _utc(value):
    instant = datetime.fromisoformat(value.replace("Z", "+00:00"))
    need(instant.tzinfo == timezone.utc and instant.year > 1, "invalid_time")
    return instant


def _executable(root, ports, build):
    path = root / "omniforge.exe"
    length = recovery._file(path, ports)
    need(0 < length <= _MAX_EXE, "wrong_binary")
    digest = sha256()
    with path.open("rb") as binary:
        opened = os.fstat(binary.fileno())
        remaining = length
        while remaining:
            part = binary.read(min(remaining, stream.CHUNK))
            need(part, "wrong_binary")
            remaining -= len(part)
            digest.update(part)
        need(not binary.read(1), "wrong_binary")
    need(os.path.samestat(opened, profile.node(path)) and recovery._file(path, ports) == length
         and digest.hexdigest() == build.sha256, "wrong_binary")


def check_stop(state, *, allow_new=False):
    """A fresh container has no earlier stop receipt. An unclean one must remain stopped."""
    need(state.get("Running") is False and state.get("Pid") == 0 and
         state.get("ExitCode") == 0 and state.get("OOMKilled") is False and not state.get("Error"),
         "stop_unconfirmed")
    if allow_new and state.get("Status") == "created":
        need(state.get("StartedAt") == state.get("FinishedAt") == "0001-01-01T00:00:00Z", "stop_unconfirmed")
        return False
    need(state.get("Status") == "exited" and _utc(state["StartedAt"]) <= _utc(state["FinishedAt"]),
         "stop_unconfirmed")
    return True


def _stopped(root, ids, ports, *, allow_new=False):
    """Bind the actual clean stop of each owned store, including its container identity."""
    stops = {}
    for name in stores.STORES:
        path = root / name
        with ports.lock(path) as handle:
            receipt = profile.checked(path, ports, lock_handle=handle)
            need(receipt["installation_id"] == ids[name] and receipt["image_id"] == profile.IMAGE,
                 "wrong_profile")
            state = profile.owned(path, receipt, ports)
            if not check_stop(state, allow_new=allow_new):
                continue
            stops[name] = dict(container=receipt["container_id"], volume=receipt["volume_pin"],
                               start=state["StartedAt"], end=state["FinishedAt"])
    return stops


def _observe(root, ports, build):
    ids = recovery._profile(root, ports)
    pending = root / "restore.pending"
    need(not pending.exists() and not pending.is_symlink(), "incomplete_restore")
    info = profile.node(root, directory=True)
    _executable(root, ports, build)
    stops = _stopped(root, ids, ports)
    identity = dict(profile=ids, build=asdict(build), root=[info.st_dev, info.st_ino],
                    stores={name: [row["container"], row["volume"]] for name, row in stops.items()})
    return dict(identity=identity, stops=stops)


@contextmanager
def _locked(roots, ports):
    with ExitStack() as stack:
        for root in sorted(roots):
            recovery._profile(root, ports)
            stack.enter_context(ports.lock(root))
        yield


def _evidence(state, archive):
    return _Evidence(profile.digest(["workbench-probe-v1", state, archive.sha256]))


def evidence(root, ports, build, archive, *, authenticated, case_reopened, citation_verified):
    """Only the trusted local probe calls this after checking the case and stopping."""
    with _redacted():
        _pin(build)
        _archive_pin(archive)
        need(authenticated is True and case_reopened is True and citation_verified is True, "probe_failed")
        with _locked([root], ports):
            return _evidence(_observe(root, ports, build), archive)


class _CheckOnly:
    """Reuse backup's complete artifact hash checks without retaining or writing bytes."""
    @staticmethod
    def put(chunk):
        pass


def _backup(root, state, archive, ports, *, current, after=None):
    """A proof alone cannot substitute for a readable, authenticated archive."""
    receipt = recovery.status(root, ports)
    need(receipt["verified"] is True and receipt["sha256"] == archive.sha256, "unverified_backup")
    recovery._archive(archive.path, root, ports, new=False)
    with archive.path.open("rb") as file:
        opened = os.fstat(file.fileno())
        doc, blobs = recovery._preflight(file, archive.sha256)
    need(os.path.samestat(opened, profile.node(archive.path)) and doc["profile"] == state["identity"]["profile"],
         "wrong_backup")
    created, verified = _utc(doc["created_at"]), _utc(receipt["verified_at"])
    need(created <= verified <= datetime.now(timezone.utc), "invalid_time")
    if after is not None:
        need(after < created, "newer_backup_required")
    if current:
        # New work must have its own verified restore. A later session, even
        # one that appears read-only, requires a new backup before return.
        written = datetime.fromtimestamp(opened.st_mtime, timezone.utc)
        need(all(created <= _utc(row["end"]) <= min(written, verified) for row in state["stops"].values()),
             "newer_backup_required" if after else "original_backup_stale")
    recovery._write_blobs(root, ports, _CheckOnly(), blobs)
    return receipt, blobs


def _read(root, ports, binding, name=PROOF):
    need(0 < recovery._file(root / name, ports) <= 65536, "invalid_update_proof")
    raw = stream.unprotect(profile.read(root, name, ports))
    need(raw.startswith(_SCOPE), "invalid_update_proof")
    doc = profile.decode(raw[len(_SCOPE):])
    stamp = _utc(doc["accepted_at"])
    need(raw == _SCOPE + profile.encoded(dict(binding=binding, accepted_at=doc["accepted_at"]))
         and _utc(binding["receipt"]["verified_at"]) <= stamp <= datetime.now(timezone.utc),
         "invalid_update_proof")
    return stamp


def _record(root, ports, binding):
    """Publish one complete local receipt. Only the candidate receives metadata."""
    path = root / PROOF
    need(not path.exists() and not path.is_symlink(), "candidate_already_recorded")
    name = "." + uuid4().hex + ".candidate"
    raw = _SCOPE + profile.encoded(dict(binding=binding, accepted_at=recovery._now()))
    profile.write(root, name, stream.protect(raw), ports, fresh=True)
    stamp = _read(root, ports, binding, name)
    os.rename(root / name, path)
    need(_read(root, ports, binding) == stamp, "invalid_update_proof")


def _verify(original, candidate, ports, previous, proposed, backup, newer):
    left = _observe(original, ports, previous)
    right = _observe(candidate, ports, proposed)
    a, b = left["identity"], right["identity"]
    need(a["root"] != b["root"] and a["profile"]["principal_id"] == b["profile"]["principal_id"]
         and len({item["profile"][k] for item in (a, b) for k in stores.STORES}) == 4
         and all(len({x[i] for item in (a, b) for x in item["stores"].values()}) == 4 for i in (0, 1)),
         "wrong_profile")
    receipt, blobs = _backup(original, left, backup, ports, current=newer is None)
    binding = dict(original=a, candidate=b, receipt=receipt)
    if newer is None:
        need(recovery.status(candidate, ports) == receipt, "wrong_restore")
        recovery._write_blobs(candidate, ports, _CheckOnly(), blobs)
        proof = candidate / PROOF
        need(not proof.exists() and not proof.is_symlink(), "candidate_already_recorded")
        latest = receipt
    else:
        accepted = _read(candidate, ports, binding)
        latest, _ = _backup(candidate, right, newer, ports, current=True, after=accepted)
    return binding, left, right, latest


def _decision(original, candidate, ports, previous, proposed, backup, newer, check):
    _pin(previous)
    _pin(proposed)
    need(previous.sequence < proposed.sequence and previous.sha256 != proposed.sha256, "not_an_upgrade")
    _archive_pin(backup)
    if newer is not None:
        _archive_pin(newer)
        need(backup.path != newer.path and backup.sha256 != newer.sha256, "newer_backup_required")
    roots = (original, candidate)
    for root in roots:
        recovery._local(root)
        need(root not in backup.path.parents and (newer is None or root not in newer.path.parents), "invalid_root")
    need(original != candidate and original not in candidate.parents and candidate not in original.parents,
         "invalid_root")
    need(callable(check), "probe_required")
    args = (original, candidate, ports, previous, proposed, backup, newer)
    with _locked(roots, ports):
        before, left, right, prior = _verify(*args)
    # The trusted launcher takes the ordinary profile lock for the real
    # startup and stop. Never hold that lock while calling it.
    target, build = (candidate, proposed) if newer is None else (original, previous)
    observed = check(target, build, backup)
    with _locked(roots, ports):
        binding, current_left, current_right, latest = _verify(*args)
        need(binding == before and latest == prior and (left == current_left if newer is None else right == current_right),
             "profile_changed")
        current = current_right if newer is None else current_left
        need(type(observed) is _Evidence and observed == _evidence(current, backup)
             and all(_utc(row["end"]) > _utc(latest["verified_at"]) for row in current["stops"].values()),
             "probe_failed")
        if newer is None:
            _record(candidate, ports, binding)
        return dict(status="accepted" if newer is None else "rollback_ready", automatic_cutover=False,
                    sequence=build.sequence, sha256=build.sha256, backup_sha256=backup.sha256,
                    newer_sha256=None if newer is None else newer.sha256)


def accept(original, candidate, ports, *, previous, proposed, backup, check):
    """Approve only the separate tested copy. The old launcher and profile remain available."""
    with _redacted():
        return _decision(original, candidate, ports, previous, proposed, backup, None, check)


def rollback(original, candidate, ports, *, previous, proposed, backup, newer, check):
    """Check readiness to reopen the previous profile without downgrading either store."""
    with _redacted():
        need(type(newer) is Archive, "newer_backup_required")
        return _decision(original, candidate, ports, previous, proposed, backup, newer, check)
