"""Apply a separately reviewed, pinned notice register to a fresh staging tree.

Call attach before generating the inventory. This collects evidence only. An
attachment is not permission to distribute. No network or package code is used.
Discard staging on any exception. Never run on a frozen candidate.
"""
from __future__ import annotations

from hashlib import sha256
import json
from pathlib import Path
import re
import stat


def _regular(path: Path) -> None:
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise ValueError(f"Expected an ordinary, unlinked file: {path.name}")


def _verified(path: Path, digest: str) -> bytes:
    if not re.fullmatch("[0-9a-f]{64}", digest):
        raise ValueError("Invalid SHA-256")
    _regular(path)
    data = path.read_bytes()
    if not data.strip() or sha256(data).hexdigest() != digest:
        raise ValueError(f"Missing or changed notice input: {path.name}")
    data.decode("utf-8")
    return data


def _encode(value: dict) -> bytes:
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def _gaps(deps: dict) -> dict:
    """Use the complete entry as identity, including origin, hash and version."""
    result = {}
    for group in ("web_lock", "go", "cargo", "python"):
        for key, entry in deps[group].items():
            if group == "web_lock" and type(entry["installed"]) is not bool:
                raise ValueError("Unknown web installation status")
            if not entry["notices"]:
                result[group, key] = entry
    return result


def attach(package: Path, review: Path, expected_sha256: str) -> dict:
    """Apply an offline review with adjacent SHA-256-named .txt files."""
    notices = package / "notices"
    target = package / "dependencies.json"
    output = package / "notice-review.json"
    for folder in (package, notices, review.parent):
        if not folder.is_dir() or folder.resolve() != folder.absolute():
            raise ValueError("Notice directories must be ordinary directories")
    if output.exists() or output.is_symlink():
        raise FileExistsError(output)
    _regular(target)
    deps = json.loads(target.read_bytes())
    register = json.loads(_verified(review, expected_sha256))
    if register["schema"] != 1 or register["external"] != deps["external"]:
        raise ValueError("Review schema or external prerequisites changed")
    for name in ("LICENSE", "web/package-lock.json", "rebuild/apps/desktop/Cargo.lock", "go.sum"):
        path = package / name
        if path.resolve() != path.absolute():
            raise ValueError("Linked input")
        _verified(path, register["inputs"][name])

    gaps = _gaps(deps)
    additions = {}
    unresolved = []
    for section in ("components", "lock_only"):
        for row in register[section]:
            group, key = row["group"], row["key"]
            entry = gaps.pop((group, key), None)
            if entry is None or entry != row["entry"]:
                raise ValueError(f"New, duplicate or changed review input: {key}")
            absent = group == "web_lock" and not entry["installed"]
            if absent != (section == "lock_only") or not row["reason"].strip():
                raise ValueError(f"Incorrect notice classification: {key}")
            if absent:
                continue
            names = set()
            for document in row["documents"]:
                digest = document["sha256"]
                name = digest + ".txt"
                if not document["source"].strip():
                    raise ValueError(f"Missing provenance: {key}")
                text = _verified(review.parent / name, digest)
                destination = notices / name
                if destination.exists() or destination.is_symlink():
                    _verified(destination, digest)
                else:
                    additions[name] = text
                names.add(name)
            if row["open"].strip():
                unresolved.append({"group": group, "key": key, "reason": row["open"]})
            elif not names:
                raise ValueError(f"No verified text or explicit blocker: {key}")
            entry["notices"] = sorted(names)
    if gaps:
        raise ValueError("Unreviewed missing notices or lock-only entries")

    report = dict(register, review_sha256=expected_sha256, unresolved=unresolved,
                  distribution="held")
    for name, text in sorted(additions.items()):
        with (notices / name).open("xb") as dest:
            dest.write(text)
    with output.open("xb") as dest:
        dest.write(_encode(report))
    target.write_bytes(_encode(deps))
    return report
