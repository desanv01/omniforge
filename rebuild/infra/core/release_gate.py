"""Run the separately retained copy using trusted system Python -I -S -B.

This verifier never imports modules from an unverified candidate. Controller and
receipt belong on independent trusted storage outside the application directory.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import time

EDITION = "personal-workbench-v1"
SCHEMA = "0019_workbench_sessions"
SEQUENCE = 6
IMAGE = "sha256:32ebb7185baf2c9d38f91684417d140c0745aeff5082dfbb62edb330c2af6197"
ACTIONS = ("verify", "browser", "desktop", "recovery", "backup", "restore", "offline-save", "offline-open",
           "rehearse", "pause-sample", "resume-sample")
RUNTIME = "rebuild/.venv/Scripts/python.exe"
VIEWER = "omniforge-workbench-desktop.exe"
REQUIRED = {"inventory.json", "launch.py", "omniforge.exe", RUNTIME, "OPERATIONS.md", "dependencies.json"}


class Blocked(ValueError):
    pass


def require(ok, reason):
    if not ok:
        raise Blocked(reason)


def compatible(kind, version, *, destination="empty"):
    """A reader decision confers no access. A working store is never an import target."""
    readers = {
        ("history", "declared-v1"): "inert-stage",
        ("paired", SCHEMA): "stopped-copy",
        ("case", "v5"): "preview-then-import",
        ("archive", "workbench-v1"): "account-restore",
        ("archive", "offline-v1"): "separate-key-restore",
    }
    require(destination == "empty" and (kind, version) in readers, "unsupported source or target")
    return readers[kind, version]


def allocation_budget(allocations):
    """Required free bytes, rounded up. Shared by the preview and the write gate."""
    require(allocations and all(type(n) is int and n >= 0 for n in allocations)
            and sum(allocations) > 0, "unknown capacity")
    return (sum(allocations) * 5 + 3) // 4


def capacity(volumes):
    """Inputs by physical volume. Count concurrent allocations and retain a 25% reserve."""
    require(type(volumes) is dict and volumes, "unknown volume")
    needed = {}
    for volume, (free, allocations) in volumes.items():
        require(type(free) is int and free >= 0, "unknown capacity")
        needed[volume] = allocation_budget(allocations)
        require(free >= needed[volume], "insufficient space")
    return needed


def host(*, python, windows, engine, image, port_free, stopped, viewer, browser, desktop):
    require(all(type(x) is bool for x in (windows, engine, port_free, stopped, viewer, browser, desktop)),
            "unknown prerequisite")
    require(python == (3, 11) and windows, "prepare Windows x64 and Python 3.11")
    require(engine and image == IMAGE, "restore the pinned local Linux image")
    require(port_free and stopped, "check port and clean shutdown")
    require(viewer if desktop else browser, "select an available viewer or browser")
    return "desktop" if desktop else "browser"


def _regular(path):
    node = path.lstat()
    require(not (getattr(node, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)
            and (stat.S_ISDIR(node.st_mode) or
                 (stat.S_ISREG(node.st_mode) and node.st_nlink == 1)), "unsafe entry")
    return stat.S_ISDIR(node.st_mode)


def inventory(root):
    require(root.is_absolute() and ".." not in root.parts, "unsafe root")
    if os.name == "nt":
        import ctypes
        require(re.fullmatch("[A-Za-z]:", root.drive) and ":" not in str(root)[2:] and
                ctypes.windll.kernel32.GetDriveTypeW(root.anchor) == 3, "fixed local volume required")
    for component in (*reversed(root.parents), root):
        require(_regular(component), "unsafe root")
    require(root.resolve(strict=True) == root, "unsafe root")
    files = {}
    stack = [root]
    while stack:
        for path in stack.pop().iterdir():
            if _regular(path):
                stack.append(path)
                continue
            key = path.relative_to(root).as_posix()
            with path.open("rb") as payload:
                files[key] = hashlib.file_digest(payload, "sha256").hexdigest()
    return dict(sorted(files.items()))


def verify(root, record, mode):
    require(mode in ACTIONS and type(record) is dict and record.get("edition") == EDITION
            and record.get("schema") == SCHEMA and type(record.get("sequence")) is int
            and record["sequence"] == SEQUENCE and record.get("image") == IMAGE
            and re.fullmatch("[0-9a-f]{40}", record.get("head", ""))
            and re.fullmatch("[0-9a-f]{40}", record.get("tree", "")), "wrong build")
    expected = record["files"]
    actual = inventory(root)
    require(REQUIRED <= expected.keys() and VIEWER in expected, "incomplete release")
    if mode not in ("desktop", "verify") and VIEWER not in actual:
        expected = {k: v for k, v in expected.items() if k != VIEWER}
    require(actual == expected, "release changed, restore a trusted copy")
    manifest = json.loads((root / "inventory.json").read_bytes())
    require(all(record[k] == manifest.get(k) for k in ("head", "tree", "edition", "schema")),
            "unexpected inventory")
    return record["head"]


def main():
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
            and sys.version_info[:2] == (3, 11) and os.name == "nt" and sys.maxsize > 2**32,
            "use trusted Windows Python 3.11 x64 with -I -S -B")
    require(len(sys.argv) == 2, "select one operation")
    folder = Path(__file__).resolve().parent
    record = json.loads((folder / "trusted.json").read_bytes())
    root = folder.parent / ("personal-" + record["head"][:10])
    mode = sys.argv[1]
    start = time.monotonic()
    print("Checking the pinned release files", flush=True)
    head = verify(root, record, mode)
    print("Verified Personal 6", head[:10], f"in {time.monotonic()-start:.3f} s", flush=True)
    if mode == "verify":
        return 0
    require(shutil.disk_usage(root).free >= (1 << 30), "low disk, preserve both installations")
    return subprocess.run([str(root / RUNTIME), "-I", "-S", "-B", str(root / "launch.py"), mode],
                          cwd=root).returncode


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Blocked as error:
        sys.exit(str(error))
    except (OSError, KeyError, TypeError, ValueError, RuntimeError):
        sys.exit("Release verification failed. Keep both installations stopped and check the repair guide.")
