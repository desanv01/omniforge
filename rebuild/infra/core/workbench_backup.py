"""Protected offline Workbench backup. The launcher supplies absolute, explicit local paths."""
import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
from uuid import UUID, uuid4

from infra.core import install_profile as profile, personal
from infra.core import workbench_backup_db as stores, workbench_backup_stream as stream
from infra.core.install_profile import need

EDITION = "personal-workbench-v1"
PROOF = "workbench-backup.proof"
_LATE_PROOF_FAILURE = "destination_published_source_proof_unconfirmed"
_SCOPE = b"OmniForge-Workbench-Verification-v1\n"
_HEX = re.compile("[0-9a-f]{64}")
_EXCLUSIONS = ["settings", "local-login", "session-keys", "setup-and-recovery-codes",
               "executable", "provider-access", "runtime", "scratch"]


@contextmanager
def _redacted():
    try:
        yield
    except profile.ProfileError:
        raise
    except Exception:
        raise profile.ProfileError("backup_unconfirmed") from None


def _now():
    return datetime.now(timezone.utc).isoformat()


def _ids(ids):
    need(type(ids) is dict and ids.keys() == {"edition", "core", "history", "principal_id"}
         and ids["edition"] == EDITION, "wrong_profile")
    values = [ids[k] for k in ("core", "history", "principal_id")]
    need(len(set(values)) == 3 and all(str(UUID(v)) == v and UUID(v).int for v in values), "wrong_profile")
    return ids


def _profile(root, ports, *, pending=False):
    _local(root)
    profile.canonical(root)
    ports.private(root, protected=True)
    if pending:
        pointer = root / "personal.json"
        need(not pointer.exists() and not pointer.is_symlink(), "occupied_store")
    return _ids(profile.decode(profile.read(root, "restore.pending" if pending else "personal.json", ports)))


def _local(path):
    need(isinstance(path, Path) and path.is_absolute(), "invalid_root")
    if os.name == "nt":
        import ctypes
        need(re.fullmatch(r"[a-zA-Z]:", path.drive) and ":" not in str(path)[2:]
             and ctypes.windll.kernel32.GetDriveTypeW(path.anchor) == 3, "invalid_root")
    need(".." not in path.parts, "invalid_root")
    for node in (*reversed(path.parents), path):
        try:
            info = node.lstat()
        except FileNotFoundError:
            need(node == path, "invalid_root")
            break
        need(not stat.S_ISLNK(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 0x400
             and (node == path or stat.S_ISDIR(info.st_mode)), "invalid_root")


def _file(path, ports):
    info = profile.node(path)
    need(info.st_nlink == 1, "shared_file")
    ports.private(path)
    return info.st_size


def _archive(path, root, ports, *, new):
    _local(path)
    need(root not in path.parents
         and re.fullmatch(r"[a-zA-Z0-9_-][a-zA-Z0-9_.-]{0,127}", path.name)
         and not path.name.endswith(".") and not path.is_reserved(), "invalid_archive")
    profile.canonical(path.parent)
    ports.private(path.parent, protected=True)
    if new:
        need(not path.exists() and not path.is_symlink(), "archive_exists")
    else:
        need(0 < _file(path, ports) <= stream.LIMIT, "invalid_archive")


def _blob_files(root, ports):
    for name in stores.STORES:
        area = root / name / "artifacts"
        for folder in (area, area / "blobs", area / "staging"):
            profile.node(folder, directory=True)
            ports.private(folder)
        if name == "history":
            need(not any((area / "blobs").iterdir()) and not any((area / "staging").iterdir()), "unsupported_state")
    files = {}
    for path in (root / "core" / "artifacts" / "blobs").iterdir():
        need(_HEX.fullmatch(path.name), "unexpected_blob")
        files[path.name] = _file(path, ports)
    # Uploads retain staged originals for reconciliation. A pending publication
    # is ruled out separately in SQL. Exclude only confirmed duplicate bytes.
    for stage in (root / "core" / "artifacts" / "staging").iterdir():
        size = _file(stage, ports)
        need(size <= 25 << 20, "pending_staging")
        with stage.open("rb") as file:
            digest = sha256()
            while chunk := file.read(stream.CHUNK):
                digest.update(chunk)
        need(files.get(digest.hexdigest()) == size, "pending_staging")
    return files


def _write_blobs(root, ports, frames, expected):
    need(_blob_files(root, ports) == expected, "artifact_mismatch")
    for key, size in sorted(expected.items()):
        frames.put(key.encode("ascii"))
        digest, total = sha256(), 0
        with (root / "core" / "artifacts" / "blobs" / key).open("rb") as file:
            while chunk := file.read(stream.CHUNK):
                digest.update(chunk)
                total += len(chunk)
                frames.put(chunk)
        need(total == size and digest.hexdigest() == key, "artifact_mismatch")
        frames.put(b"")
    frames.put(b"")


def _read_blobs(frames, root=None, ports=None):
    files = {}
    while key := frames.take().decode("ascii"):
        need(_HEX.fullmatch(key) and key not in files, "invalid_blob")
        digest, total = sha256(), 0
        if root is not None:
            path = root / "core" / "artifacts" / "blobs" / key
            with path.open("xb") as file:
                ports.private(path)
                for chunk in frames.section():
                    need(file.write(chunk) == len(chunk), "artifact_write")
                file.flush()
                os.fsync(file.fileno())
            total = _file(path, ports)
            with path.open("rb") as file:
                while chunk := file.read(stream.CHUNK):
                    digest.update(chunk)
        else:
            for chunk in frames.section():
                total += len(chunk)
                digest.update(chunk)
        need(digest.hexdigest() == key, "artifact_mismatch")
        files[key] = total
    return files


def _manifest(ids, created, offline=False):
    return dict(profile=ids, created_at=created, schema=stores.SCHEMA, image=profile.IMAGE,
                stores=list(stores.STORES), exclusions=_EXCLUSIONS,
                protection="separate-key-v1" if offline else "windows-current-user")


def _read_manifest(frames, offline=False):
    raw = frames.take()
    doc = profile.decode(raw)
    need(raw == profile.encoded(_manifest(_ids(doc["profile"]), doc["created_at"], offline)), "unsupported_backup")
    need(datetime.fromisoformat(doc["created_at"]).tzinfo == timezone.utc, "invalid_backup")
    return doc


def _preflight(file, expected, recovery_key=None):
    file.seek(0)
    frames = stream.Frames(file, writing=False, recovery_key=recovery_key)
    doc = _read_manifest(frames, recovery_key is not None)
    for name in stores.STORES:
        need(sum(map(len, frames.section())) > 0, "incomplete_backup")
        if name == "history":
            stores.seed_flags(profile.decode(frames.take()))
        need(_HEX.fullmatch(frames.take().decode("ascii")), "incomplete_backup")
    blobs = _read_blobs(frames)
    frames.finish(expected)
    return doc, blobs


def create(root, target, ports, *, recovery_key=None, before_write=None):
    """Create a new encrypted file. Readback alone never constitutes recovery verification."""
    with _redacted():
        ids = _profile(root, ports)
        _archive(target, root, ports, new=True)
        with ports.lock(root):
            need(ids == _profile(root, ports))
            stores.quiet(root, ids, ports)
            if before_write:
                before_write()
            with target.open("xb") as file:
                ports.private(target)
                frames = stream.Frames(file, writing=True, recovery_key=recovery_key)
                frames.put(profile.encoded(_manifest(ids, _now(), recovery_key is not None)))
                for name in stores.STORES:
                    blobs = stores.dump(root, name, ids, ports, frames)
                stores.quiet(root, ids, ports)
                _write_blobs(root, ports, frames, blobs)
                frames.put(b"complete")
                file.flush()
                os.fsync(file.fileno())
            expected = frames.fingerprint.hexdigest()
            need(_file(target, ports) == frames.size and _profile(root, ports) == ids)
            with target.open("rb") as file:
                _preflight(file, expected, recovery_key)
            return dict(status="created", verified=False, sha256=expected, bytes=frames.size)


def _stage_proof(root, ports, ids, receipt):
    body = _SCOPE + profile.encoded(dict(profile=ids, receipt=receipt))
    raw = stream.protect(body)
    temp = "." + uuid4().hex + ".proof"
    profile.write(root, temp, raw, ports, fresh=True)
    need(stream.unprotect(profile.read(root, temp, ports)) == body, "proof_unconfirmed")
    return temp, body


def _promote_proof(root, ports, staged):
    temp, body = staged
    need(stream.unprotect(profile.read(root, temp, ports)) == body, "proof_unconfirmed")
    os.replace(root / temp, root / PROOF)
    need(stream.unprotect(profile.read(root, PROOF, ports)) == body, "proof_unconfirmed")


def status(root, ports):
    """Last independently verified recovery for this profile. No database start or archive access."""
    try:
        ids = _profile(root, ports)
        raw = stream.unprotect(profile.read(root, PROOF, ports))
        need(raw.startswith(_SCOPE))
        data = profile.decode(raw[len(_SCOPE):])
        receipt = data["receipt"]
        need(data["profile"] == ids and receipt.keys() == {"status", "verified", "sha256", "verified_at"}
             and receipt["status"] == "verified" and receipt["verified"] is True
             and _HEX.fullmatch(receipt["sha256"])
             and datetime.fromisoformat(receipt["verified_at"]).tzinfo == timezone.utc)
        return receipt
    except Exception:
        return {"status": "unverified", "verified": False}


def _source_absent(ids, ports):
    # LOST has no trusted source path to lock. Inspect only the authenticated
    # manifest's exact store names, including volumes left without containers.
    for store in stores.STORES:
        name = "omniforge-core-" + UUID(ids[store]).hex
        need(ports.absent("container", name) is None, "stop_unconfirmed")
        need(ports.absent("volume", name + "-data") is None, "stop_unconfirmed")


def _recover(file, doc, blobs, destination, ports, expected, recovery_key, *, source_root):
    file.seek(0)
    frames = stream.Frames(file, writing=False, recovery_key=recovery_key)
    need(_read_manifest(frames, recovery_key is not None) == doc, "backup_changed")
    # Preparation itself must leave an unlaunchable installation, including if
    # interrupted before we can acquire the destination lock.
    personal.prepare(destination, ports, workbench=True, restore_pending=True)
    with ports.lock(destination):
        fresh = _profile(destination, ports, pending=True)
        source = doc["profile"]
        need(not {fresh["history"], fresh["core"]} & {source["history"], source["core"]})
        ids = _ids(dict(fresh, principal_id=source["principal_id"]))
        profile.write(destination, "restore.pending", profile.encoded(ids), ports)
        need(_profile(destination, ports, pending=True) == ids, "wrong_owner")
        stores.quiet(destination, ids, ports, new=True)
        for name in stores.STORES:
            expected_blobs = stores.load(destination, name, ids, ports, frames)
        stores.quiet(destination, ids, ports)
        need(blobs == expected_blobs == _read_blobs(frames, destination, ports), "artifact_mismatch")
        frames.finish(expected)
        need(_blob_files(destination, ports) == blobs, "artifact_mismatch")
        receipt = dict(status="verified", verified=True, sha256=expected, verified_at=_now())
        _promote_proof(destination, ports, _stage_proof(destination, ports, ids, receipt))
        need(_profile(destination, ports, pending=True) == ids, "wrong_owner")
        # Keep the destination locked and unlaunchable through final source verification.
        if source_root is None:
            _source_absent(source, ports)
        else:
            need(_profile(source_root, ports) == source, "wrong_owner")
            stores.quiet(source_root, source, ports)
            staged = _stage_proof(source_root, ports, source, receipt)
        need(_profile(destination, ports, pending=True) == ids, "wrong_owner")
        os.rename(destination / "restore.pending", destination / "personal.json")
        if source_root is not None:
            # The rename commits the destination. Never advertise this recovery
            # on the source while the destination is still pending.
            try:
                need(_profile(destination, ports) == ids and _profile(source_root, ports) == source,
                     "wrong_owner")
                _promote_proof(source_root, ports, staged)
            except (Exception, KeyboardInterrupt):
                raise profile.ProfileError(_LATE_PROOF_FAILURE) from None
        return receipt


def restore(archive, destination, ports, *, expected_sha256, source_root=None, recovery_key=None, before_write=None):
    """Verify the complete stream before reserving a new installation. No active profile required."""
    with _redacted():
        need(_HEX.fullmatch(expected_sha256), "invalid_confirmation")
        _local(destination)
        profile.canonical(destination, new=True)
        _archive(archive, destination, ports, new=False)
        with archive.open("rb") as file:
            doc, blobs = _preflight(file, expected_sha256, recovery_key)
            if source_root is None:
                _source_absent(doc["profile"], ports)
                if before_write:
                    before_write()
                return _recover(file, doc, blobs, destination, ports, expected_sha256, recovery_key,
                                source_root=None)
            need(source_root not in destination.parents and source_root not in archive.parents, "invalid_root")
            ids = _profile(source_root, ports)
            with ports.lock(source_root):
                need(_profile(source_root, ports) == ids == doc["profile"], "wrong_owner")
                stores.quiet(source_root, ids, ports)
                if before_write:
                    before_write()
                return _recover(file, doc, blobs, destination, ports, expected_sha256, recovery_key,
                                source_root=source_root)


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise profile.ProfileError("invalid_arguments")


def main(argv=None, *, ports=None):
    parser = _Parser(prog="workbench-backup", description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    save = actions.add_parser("create")
    save.add_argument("root", type=Path)
    save.add_argument("target", type=Path)
    recover = actions.add_parser("restore")
    recover.add_argument("archive", type=Path)
    recover.add_argument("destination", type=Path)
    recover.add_argument("sha256")
    recover.add_argument("--source-root", type=Path)
    actions.add_parser("status").add_argument("root", type=Path)
    try:
        args = parser.parse_args(argv)
        adapter = ports if ports is not None else profile.WindowsPorts()
        if args.action == "create":
            result = create(args.root, args.target, adapter)
        elif args.action == "restore":
            result = restore(args.archive, args.destination, adapter, expected_sha256=args.sha256,
                             source_root=args.source_root)
        else:
            result = status(args.root, adapter)
        print(json.dumps(result, sort_keys=True))
        return 0
    except KeyboardInterrupt:
        print('{"status":"unconfirmed","code":"interrupted"}')
        return 130
    except Exception as exc:
        code = exc.code if type(exc) is profile.ProfileError else "backup_unconfirmed"
        state = "destination_published" if code == _LATE_PROOF_FAILURE else "unconfirmed"
        print(json.dumps({"status": state, "code": code}, sort_keys=True))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
