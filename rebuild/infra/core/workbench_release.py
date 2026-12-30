"""Windows side-by-side launcher. Packaging pins the local inventory digest in launch.py."""
import time

LAUNCH_STARTED = time.monotonic()

from hashlib import file_digest, sha256
from importlib import import_module
import json
import os
import re
from pathlib import Path
import shutil
import stat
import sys
from concurrent.futures import ThreadPoolExecutor

HERE = Path(__file__).resolve().parent
CORE = HERE / "rebuild"
EXE = HERE / "omniforge.exe"
VIEWER = HERE / "omniforge-workbench-desktop.exe"
PIN = "@WORKBENCH_INVENTORY_SHA256@"
INVALID = "Release files changed or unavailable. Keep the profile stopped and restore the original release."


def digest(path):
    try:
        # Refuse devices before opening. Validate type and link count again
        # on the same handle whose bytes are hashed.
        if not path.is_file() or path.resolve(strict=True) != path:
            raise SystemExit(INVALID)
        with path.open("rb") as file:
            info = os.fstat(file.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise SystemExit(INVALID)
            return file_digest(file, "sha256").hexdigest()
    except OSError:
        raise SystemExit(INVALID) from None


def manifest():
    source = HERE / "inventory.json"
    raw = source.read_bytes()
    if sha256(raw).hexdigest() != PIN:
        raise SystemExit(INVALID)
    return json.loads(raw)


def inventory():
    return manifest()["files"]


def identity(mode, ids, head):
    if mode not in ("browser", "desktop", "recovery") or not re.fullmatch("[0-9a-f]{40}", head):
        raise SystemExit(INVALID)
    kind = "Recovered copy" if mode == "recovery" else "Primary"
    nickname = sha256((ids["history"] + ":" + ids["core"]).encode("ascii")).hexdigest()[:10]
    return (head[:10], f"{kind} · {nickname}")


def verify(binary):
    if binary.name not in (EXE.name, VIEWER.name) or digest(binary) != inventory()[binary.name]:
        raise SystemExit(INVALID)


def check_runtime(desktop):
    files = inventory()

    def verify_file(item):
        name, expected = item
        if name == VIEWER.name and not desktop:
            return
        if digest(HERE / name) != expected:
            raise SystemExit(INVALID)

    with ThreadPoolExecutor(max_workers=4) as pool:
        for _ in pool.map(verify_file, files.items()):
            pass
    # A single traversal, including hidden directories. Never silently skip
    # an unreadable subtree or follow a redirected runtime directory.
    pending = [CORE]
    while pending:
        folder = pending.pop()
        info = folder.lstat()
        if not stat.S_ISDIR(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise SystemExit(INVALID)
        with os.scandir(folder) as entries:
            for item in entries:
                if item.is_dir(follow_symlinks=False):
                    pending.append(Path(item.path))
                elif item.is_symlink() or (
                        item.name.lower().endswith((".py", ".pyc", ".pyd", ".pth", ".dll", ".exe", ".zip"))
                        and Path(item.path).relative_to(HERE).as_posix() not in files):
                    raise SystemExit(INVALID)


def install(root, binary, ports):
    from infra.core import install_profile as profile
    target = root / binary.name
    verify(binary)
    if not target.exists():
        with binary.open("rb") as source, target.open("xb") as output:
            shutil.copyfileobj(source, output)
    profile.node(target)
    ports.private(target)
    verify(target)


def confirm_backup():
    print("Space for a full backup and local recovery is not assured. Keep the original.")
    return input("Type BACKUP to create an unverified archive anyway > ") == "BACKUP"


def _prepare_services():
    """Load the profile dependencies and establish the one-way offline policy."""
    from infra.core.install_profile import ProfileError
    started = time.monotonic()
    try:
        from infra.core import personal, workbench_backup
        from services.api.review import example
        example.hold_for_personal_release()
    except Exception:
        raise ProfileError("service_modules_unavailable") from None
    return personal, workbench_backup, time.monotonic() - started


def _after_hold(preparing):
    preparing.result()
    return _load_services()


def _load_services():
    # Only after the complete runtime gate and the offline release hold.
    # Import definitions, never build an app, open a store or create a worker.
    from infra.core.install_profile import ProfileError
    started = time.monotonic()
    try:
        for module in ("uvicorn", "services.api.app", "services.api.workbench.routes",
                       "services.api.workbench.diagnostics", "cryptography.x509"):
            import_module(module)
    except Exception:
        raise ProfileError("service_modules_unavailable") from None
    return time.monotonic() - started


def run():
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and
            Path(sys.executable).resolve() == (CORE / ".venv/Scripts/python.exe").resolve()):
        raise SystemExit("Use the Workbench launchers in this release.")
    actions = ("browser", "desktop", "recovery", "backup", "restore", "verify", "diagnose",
               "offline-save", "offline-open", "rehearse", "pause-sample", "resume-sample")
    if len(sys.argv) != 2 or sys.argv[1] not in actions:
        raise SystemExit("Select one Workbench launcher.")
    mode = sys.argv[1]
    started = time.monotonic()
    cpu = time.process_time()
    print(f"Python launcher initialized in {started-LAUNCH_STARTED:.3f} s. Checking release files.", flush=True)
    check_runtime(mode in ("desktop", "verify"))
    print(f"Runtime verified in {time.monotonic()-started:.3f} s "
          f"(launcher CPU {time.process_time()-cpu:.3f} s)", flush=True)
    if mode == "verify":
        print("Pinned Workbench files match. No profile was opened.")
        return 0
    start = time.monotonic()
    os.chdir(CORE)
    sys.path.append(str(CORE / ".venv/Lib/site-packages"))
    sys.path.insert(0, str(CORE))
    from infra.core import install_profile as profile
    primary_start = mode in ("browser", "desktop")
    if not primary_start:
        personal, backup, _ = _prepare_services()
        from infra.core import personal_rehearsal as controls, recovery_target
    ports = profile.WindowsPorts()
    home = Path(os.environ["LOCALAPPDATA"])
    profile.need(home.is_absolute() and len(home.drive) == 2, "invalid_root")
    profile.local(home)
    profile.node(home, directory=True)
    primary = home / "OmniForge-Personal-6"

    def select(allow_primary):
        label = "Primary or recovery ID" if allow_primary else "Recovery ID"
        key = input(label + " (keep the volume prefix for alternate copies) > ").strip()
        return recovery_target.select(home, key, primary=allow_primary)
    folder = home / "OmniForge-Personal-6-Backups"
    profile.local(primary)
    profile.local(folder)
    print(f"Launcher modules and local profile location verified in {time.monotonic()-start:.3f} s", flush=True)
    if mode == "diagnose":
        print("Browser installation unverified. Desktop viewer", "present" if VIEWER.exists() else "absent")
        print("Checking the local engine image, volume, and loopback port. No store is opened.")
        controls.reserve(home, ports, mode=mode, preview=True)
        personal.preflight(8827)
        print("Loopback port available. Store ownership and shutdown are checked when starting.")
        return 0
    if mode in ("rehearse", "pause-sample", "resume-sample"):
        job = input("Synthetic rehearsal ID > ").strip().lower() if mode == "resume-sample" else None
        controls.reserve(home, ports, mode=mode)
        controls.rehearse(primary, ports, pause=mode == "pause-sample", resume=mode == "resume-sample",
                           operation=job)
        return 0
    if mode in ("backup", "restore", "offline-save", "offline-open"):
        from uuid import uuid4
        if mode in ("backup", "offline-save"):
            controls.reserve(home, ports, mode=mode, preview=True)
            print("Docker backing space is unconfirmed until the recovery drive is selected.")
            profile.need(confirm_backup(), "backup_cancelled")
            source = select(True)
            backup._profile(source, ports)
            controls.reserve(home, ports, mode=mode)
            if not folder.exists():
                profile.canonical(folder, new=True)
                folder.mkdir()
                ports.protect(folder)
            target = folder / (uuid4().hex + ".ofbackup")
            material = (controls.material(home, target.stem, ports, create=True, exclude=source.parent)
                        if mode == "offline-save" else None)
            def confirm_space():
                controls.reserve(home, ports, mode=mode)
            saved = backup.create(source, target, ports, recovery_key=material, before_write=confirm_space)
            print("Created an unverified archive in the private backup folder. Record these locally.")
            print(target.name, saved["sha256"])
            print("Keep the original stopped. Restore into the unused recovery profile to verify.")
        else:
            letter = input("Destination drive letter, or Enter for the current profile volume > ").strip().upper()
            key = (letter + ":" if letter else "") + uuid4().hex
            restored = recovery_target.select(home, key)
            backing = recovery_target.drive_root(input("Confirmed Docker data drive letter > ").strip())
            verify_target = recovery_target.restoration(home, restored, backing, ports, mode)
            name = input("Local backup filename including .ofbackup > ").strip()
            pin = input("Expected SHA-256 from creation > ").strip().lower()
            profile.need(re.fullmatch(r"[a-f0-9]{32}\.ofbackup", name) and
                         re.fullmatch(r"[a-f0-9]{64}", pin), "invalid_archive")
            profile.canonical(restored, new=True)
            source = None if input("Is the source unavailable? Type LOST or press Enter for verification > ") == "LOST" else select(True)
            print("New recovery ID. Keep it locally even if interrupted.", key, flush=True)
            material = (controls.material(home, Path(name).stem, ports, create=False, exclude=restored.parent)
                        if mode == "offline-open" else None)
            receipt = backup.restore(folder / name, restored, ports, expected_sha256=pin, source_root=source,
                                     recovery_key=material, before_write=verify_target)
            profile.need(receipt["verified"], "restore_unconfirmed")
            print("Verified independent restore. Choose recovery from OmniForge.cmd for a fresh sign-in.")
        return 0
    root = select(False) if mode == "recovery" else primary
    profile.local(root)
    with ThreadPoolExecutor(max_workers=1) as pool:
        return _interactive(root, ports, mode, pool)


def _interactive(root, ports, mode, pool):
    from infra.core import install_profile as profile, personal_rehearsal as controls, workbench_desktop
    # Serialize setup before a profile lock even exists. Release this short
    # claim before the viewer's own session/focus protocol takes over.
    with workbench_desktop._Windows().claim("Preparation") as first:
        profile.need(first, "startup_in_progress")
        print("Checking the pinned engine and storage while loading local services", flush=True)
        start = time.monotonic()
        # Keep SQLAlchemy/FastAPI imports on one worker. The independent
        # space check only needs the standard library. No profile operation
        # or service import can pass a failed policy installation.
        cpu = time.process_time()
        preparing = pool.submit(_prepare_services)
        loading = pool.submit(_after_hold, preparing)
        controls.reserve(root.parent, ports, mode=mode)
        print(f"Engine and storage checked in {time.monotonic()-start:.3f} s", flush=True)
        waiting = time.monotonic()
        personal, backup, elapsed = preparing.result()
        print(f"Profile modules and offline hold ready in {elapsed:.3f} s (overlapping). "
              f"Final wait {time.monotonic()-waiting:.3f} s. "
              f"Launcher CPU during checks {time.process_time()-cpu:.3f} s.", flush=True)
        if loading.done():
            loading.result()  # Fail early if the parallel check already failed.
        if not root.exists():
            profile.need(mode != "recovery", "restore_first")
            personal.preflight(8827)
            loading.result()  # Do not provision anything on an import failure.
            start = time.monotonic()
            print("Preparing new local stores. Wait for both stores before signing in.", flush=True)
            personal.prepare(root, ports, workbench=True)
            print(f"First profile prepared in {time.monotonic()-start:.3f} s", flush=True)
        start = time.monotonic()
        ids = backup._profile(root, ports)
        ports.release_profile = ids
        ports.release_identity = identity(mode, ids, manifest()["head"])
        profile.need(not (root / "restore.pending").exists() and not (root / "restore.pending").is_symlink(),
                     "incomplete_restore")
        install(root, EXE, ports)
        if mode == "desktop":
            install(root, VIEWER, ports)
        print(f"Profile and installed binaries verified in {time.monotonic()-start:.3f} s", flush=True)

    # On a return, hide the remaining import cost behind the ordered store
    # starts. Join before the first schema check, also on a failed launch.
    def finish_loading():
        start = time.monotonic()
        duration = loading.result()
        pool.shutdown()
        personal._report(f"Service modules loaded in {duration:.3f} s (overlapping). "
                         f"Final wait {time.monotonic()-start:.3f} s.")

    ports.finish_loading = finish_loading
    ports.launch_started = LAUNCH_STARTED
    print("First sign-in only. Read the setup file locally. Never share the code.")
    print(root / "setup-code.txt", flush=True)
    if mode == "desktop":
        status = workbench_desktop.launch(root, ports, root / VIEWER.name, inventory()[VIEWER.name])
        return 0 if status in (0, 5) else 1
    sys.argv = ["personal", "run-workbench", str(root), "--port", "8827"]
    return personal.main(ports=ports)


if __name__ == "__main__":
    try:
        raise SystemExit(run())
    except (Exception, KeyboardInterrupt) as failure:
        profile = sys.modules.get("infra.core.install_profile")
        code = failure.code if profile and type(failure) is profile.ProfileError else "unconfirmed"
        if code in ("startup_in_progress", "desktop_busy", "operation_busy"):
            print(f"Workbench is busy ({code}). Wait for startup or use the existing window.", file=sys.stderr)
        else:
            print(f"Workbench unavailable ({code}). Check shutdown results. Preserve both profiles. "
                  "See OPERATIONS.md.", file=sys.stderr)
        raise SystemExit(1) from None
