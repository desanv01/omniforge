"""Fixed local actions for an offline copy and synthetic rehearsal. Never selects a live source."""
import ctypes
import os
from pathlib import Path
import re
import secrets
import shutil
from uuid import uuid4

from infra.core import install_profile as profile, workbench_backup_stream as stream
from infra.core.install_profile import need

SCOPE = b"OmniForge-Personal-6-Synthetic\n"
MARKER = "synthetic-comparison.proof"


def _volume(path):
    kernel = ctypes.windll.kernel32
    mount = ctypes.create_unicode_buffer(32768)
    name = ctypes.create_unicode_buffer(128)
    need(kernel.GetVolumePathNameW(str(path), mount, len(mount)) and
         kernel.GetVolumeNameForVolumeMountPointW(mount.value, name, len(name)) and name.value,
         "volume_unconfirmed")
    return name.value.casefold()


def requirements(mode):
    """Conservative simultaneous Windows allocation plus an engine filesystem check."""
    from infra.core.release_gate import allocation_budget
    restore = mode in ("restore", "offline-open", "restore after new backup")
    amount = stream.LIMIT if restore or mode in ("backup", "offline-save") else 1 << 30
    database = 2 * stream.LIMIT if restore else 1 << 30
    retained = stream.LIMIT if mode == "restore after new backup" else 0
    return {"Windows": retained + allocation_budget([amount, database, 512 << 20]),
            "Engine": allocation_budget([database])}


def capacity_report(free, mode):
    lines = []
    for name, required in requirements(mode).items():
        available = free[name]
        need(type(available) is int and available >= 0, "unknown_capacity")
        short = max(0, required - available)
        gib = 1 << 30
        lines.append(f"{name} {mode} requires {required/gib:g} GiB, "
                     f"{available/gib:.3f} GiB free, {short:,} bytes short.")
    return lines


def reserve(home, ports, *, mode, preview=False):
    """Never count deletion of the original. Show backup and restore separately."""
    profile.local(home)
    profile.node(home, directory=True)
    image = profile.one(ports, ["image", "inspect", profile.IMAGE])
    need(image["Id"] == profile.IMAGE and image["Os"] == "linux" and image["Architecture"] == "amd64",
         "image_unavailable")
    df = ports.docker_call(["run", "--rm", "--pull", "never", "--network", "none", "--read-only",
                            "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                            "--entrypoint", "/bin/df", profile.IMAGE, "-Pk", "/"])
    row = df.decode("ascii").splitlines()[-1].split()
    need(len(row) == 6 and row[-1] == "/" and row[3].isdigit(), "unknown_capacity")
    engine = int(row[3]) * 1024
    free = {"Windows": shutil.disk_usage(home).free, "Engine": engine}
    def fits(action):
        return all(free[k] >= n for k, n in requirements(action).items())

    if preview:
        print(f"Selected Windows volume {home.drive}")
        for action in ("backup", "restore", "restore after new backup"):
            print(*capacity_report(free, action), sep="\n")
    need(fits(mode), "insufficient_space")
    return fits("restore after new backup" if mode in ("backup", "offline-save") else "restore")


def separate_key(home, volume, exclude):
    need(_volume(volume) not in (_volume(home), _volume(exclude)), "separate_volume_required")


def material(home, archive, ports, *, create, exclude):
    """The operator supplies only a local volume letter, never recovery material in the shell."""
    drive = input("Separate protected key volume letter, without colon > ").strip().upper()
    need(os.name == "nt" and re.fullmatch("[A-Z]", drive) and drive + ":" != home.drive.upper(),
         "separate_volume_required")
    volume = Path(drive + ":\\")
    need(ctypes.windll.kernel32.GetDriveTypeW(str(volume)) in (2, 3), "local_volume_required")
    need(re.fullmatch("[a-f0-9]{32}", archive), "invalid_archive")
    separate_key(home, volume, exclude)
    need(not create or shutil.disk_usage(volume).free >= 5 * (1 << 20) // 4, "insufficient_space")
    folder = volume / "OmniForge-Recovery"
    if create and not os.path.lexists(folder):
        profile.canonical(folder, new=True)
        folder.mkdir()
        ports.protect(folder)
    profile.node(folder, directory=True)
    profile.canonical(folder)
    ports.private(folder, protected=True)
    name = archive + ".key"
    if create:
        key = secrets.token_bytes(32)
        profile.write(folder, name, key, ports, fresh=True)
    info = profile.node(folder / name)
    need(info.st_nlink == 1 and info.st_size == 32, "invalid_recovery_material")
    raw = profile.read(folder, name, ports)
    need(len(raw) == 32 and (not create or secrets.compare_digest(key, raw)), "invalid_recovery_material")
    return raw


def _claims(ids, scope):
    need(str(scope.owner) == ids["principal_id"], "wrong_owner")
    return dict(profile=ids, workspace=str(scope.id), generation=str(scope.generation))


def comparison(root, ports, scope):
    from infra.core import workbench_backup as backup
    if not os.path.lexists(root / MARKER):
        return None
    body = stream.unprotect(profile.read(root, MARKER, ports))
    need(body.startswith(SCOPE), "comparison_unconfirmed")
    doc = profile.decode(body[len(SCOPE):])
    need(doc["claims"] == _claims(backup._profile(root, ports), scope), "stale_comparison")
    return doc["counts"]


def _sample(folder, *, pause, resume):
    from infra.migration import candidate, training
    manifest, blobs = training.training()
    stage = folder / "copy"
    pin = folder / "operation.json"
    if not resume:
        values = dict(owner=str(uuid4()), workspace=str(uuid4()), operation=str(uuid4()))
        with pin.open("xb") as file:
            file.write(profile.encoded(values))
            file.flush()
            os.fsync(file.fileno())
    need(profile.node(pin).st_size <= 512, "invalid_comparison")
    values = profile.decode(pin.read_bytes())
    need(values.keys() == {"owner", "workspace", "operation"}, "invalid_comparison")
    values["check"] = lambda scope: scope in ("North", "South")

    def stop(stage, completed):
        if pause and stage == "after_batch":
            raise InterruptedError

    try:
        candidate.run(stage, manifest, blobs, **values, batch_size=4, fault=stop)
    except InterruptedError:
        if not pause:
            raise
        result = candidate.compare(stage, manifest, blobs, **values)
        need(result["ready"] is False, "unexpected_publication")
        return None
    result = candidate.compare(stage, manifest, blobs, **values)
    need(result["ready"] is True, "comparison_failed")
    values["check"] = lambda scope: scope == "North"
    note = candidate.read(stage, manifest, blobs, **values, scope="North", kind="note", key="1", revision=1)
    item = candidate.read(stage, manifest, blobs, **values, scope="North", kind="original", key="2", revision=1)
    need(note["refs"][0]["key"] == "2" and item["artifact"][28:40] == b"Review ready", "citation_failed")
    return result["counts"]


def rehearse(root, ports, *, pause=False, resume=False, operation=None):
    from uuid import UUID
    from infra.core import personal, workbench_backup as backup, workbench_backup_db as stores
    from services.api import db
    from services.api.workbench import access
    from services.api.workbench.release import Counts

    ids = backup._profile(root, ports)
    if resume:
        need(type(operation) is str and re.fullmatch("[a-f0-9]{32}", operation), "invalid_operation")
    else:
        operation = uuid4().hex
        print("Synthetic rehearsal ID. Keep for explicit resume.", operation, flush=True)
    folder = root / ("synthetic-release-" + operation)
    with ports.lock(root):
        need(ids == backup._profile(root, ports), "wrong_profile")
        stores.quiet(root, ids, ports)
        if not resume:
            need(not os.path.lexists(folder), "use_resume_for_existing_rehearsal")
            folder.mkdir()
            ports.protect(folder)
        profile.node(folder, directory=True)
        ports.private(folder, protected=True)
        counts = _sample(folder, pause=pause, resume=resume)
        if counts is None:
            print("Stopped after the first batch. No cases published. Choose Resume rehearsal explicitly.")
            return
        with personal._database(root / "core", ids["core"], ports) as settings:
            engine = db.engine_for(settings)
            try:
                with engine.connect() as conn:
                    scope = access.current(conn, UUID(ids["principal_id"]))
            finally:
                engine.dispose()
        stores.quiet(root, ids, ports)
        doc = dict(claims=_claims(ids, scope), counts=Counts.model_validate(counts).model_dump())
        body = SCOPE + profile.encoded(doc)
        temp = "." + uuid4().hex + ".proof"
        profile.write(root, temp, stream.protect(body), ports, fresh=True)
        os.replace(root / temp, root / MARKER)
        need(comparison(root, ports, scope) == counts, "comparison_unconfirmed")
        print("Synthetic comparison only. B.txt second occurrence verified. No personal switch.")
        print(counts)
