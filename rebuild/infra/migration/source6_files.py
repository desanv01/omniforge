"""Closed, metadata-only manifest for a stopped disposable synthetic replica."""
from collections import Counter
from contextlib import closing
import ctypes
from hashlib import sha256
import json
import os
from pathlib import Path, PureWindowsPath
import re
import sqlite3
import stat

from infra.migration.source6_schema import assert_declarations, compare_schema, sqlite_snapshot


KINDS = frozenset({
    "sqlite", "external_blob", "original", "attachment", "archive", "report", "draft",
    "transcript", "journal", "config_reference", "optional_index",
})
_SIDECARS = ("-wal", "-shm", "-journal")
_HEX = re.compile("[a-f0-9]{64}")
_ID = re.compile("[a-zA-Z0-9._:-]{1,100}")


def _ordinary(info):
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError("unexpected_link")
    if not stat.S_ISDIR(info.st_mode) and (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1):
        raise ValueError("unexpected_file_type")


def _walk(root):
    if not root.is_absolute() or ".." in root.parts or root.drive.startswith("\\\\"):
        raise ValueError("unsafe_root")
    if os.name == "nt" and (len(root.drive) != 2 or ":" in str(root)[2:]
                            or ctypes.windll.kernel32.GetDriveTypeW(root.anchor) != 3):
        raise ValueError("unsafe_root")
    for parent in (*reversed(root.parents), root):
        _ordinary(parent.lstat())
    todo, files, seen = [root], {}, set()
    while todo:
        folder = todo.pop()
        for child in folder.iterdir():
            info = child.lstat()
            _ordinary(info)
            name = child.relative_to(root).as_posix()
            if (name.casefold() in seen or ":" in name or "\\" in name
                    or child.name.endswith((".", " ")) or PureWindowsPath(child.name).is_reserved()):
                raise ValueError("ambiguous_path")
            seen.add(name.casefold())
            if stat.S_ISDIR(info.st_mode):
                todo.append(child)
            else:
                files[name] = info
    return files


def _identity(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def file_inventory(root: Path, declared: dict) -> dict:
    """Only hash predeclared synthetic files. Refuse any sidecar before opening any body.

    declared[relative POSIX path] = {kind, bytes, sha256}. A restricted config
    reference records no content, size or digest and must use None for both.
    """
    if type(declared) is not dict:
        raise ValueError("missing_file_manifest")
    files = _walk(root)
    sidecars = [suffix for suffix in _SIDECARS if any(n.lower().endswith(suffix) for n in files)]
    if sidecars:
        raise ValueError("unsettled_sqlite:" + ",".join(sidecars))
    # Keys only ever select an existing name from the walk, never a supplied path.
    if files.keys() != declared.keys():
        raise ValueError("partial_file_manifest")
    for name, spec in declared.items():
        if (type(spec) is not dict or set(spec) != {"kind", "bytes", "sha256"} or spec["kind"] not in KINDS):
            raise ValueError("unknown_file")
        if spec["kind"] == "config_reference":
            if spec["bytes"] is not None or spec["sha256"] is not None:
                raise ValueError("restricted_reference")
        elif (type(spec["bytes"]) is not int or spec["bytes"] != files[name].st_size
              or type(spec["sha256"]) is not str or not _HEX.fullmatch(spec["sha256"])):
            raise ValueError("invalid_file_metadata")
    counts, digests, total = Counter(), Counter(), 0
    for name, spec in declared.items():
        counts[spec["kind"]] += 1
        if spec["kind"] == "config_reference":
            continue
        digest = sha256()
        with (root / name).open("rb") as stream:
            if _identity(os.fstat(stream.fileno())) != _identity(files[name]):
                raise ValueError("file_drift")
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(block)
        if digest.hexdigest() != spec["sha256"]:
            raise ValueError("file_digest")
        digests[spec["sha256"]] += 1
        total += spec["bytes"]
    if {k: _identity(v) for k, v in files.items()} != {k: _identity(v) for k, v in _walk(root).items()}:
        raise ValueError("file_drift")
    # Paths stay in the caller's private manifest. Equal bytes retain all origins.
    return {"counts": dict(counts), "bytes": total, "duplicate_origins": sum(v - 1 for v in digests.values()),
            "manifest_sha256": _digest(declared)}


def _digest(value):
    return sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()


def traffic_inventory(connection, baseline, declared):
    """Reconcile both directions using body sizes and blob references only."""
    current = sqlite_snapshot(connection)
    if current["store"] != "traffic" or not compare_schema(baseline, current)["matches"]:
        raise ValueError("traffic_schema")
    blobs = {}
    for name, spec in declared.items():
        if spec["kind"] != "external_blob":
            continue
        digest = spec["sha256"]
        if not _HEX.fullmatch(digest) or digest in blobs:
            raise ValueError("ambiguous_blob")
        prefix = f"_blobs/sha256/{digest[:2]}/"
        if name not in {prefix + digest + ".bin", prefix + digest[2:4] + "/" + digest + ".bin"}:
            raise ValueError("blob_path")
        blobs[digest] = spec["bytes"]
    refs = set(connection.execute("SELECT hash, exchange_id FROM main.blob_refs"))
    if {digest for digest, _ in refs} != set(blobs):
        raise ValueError("blob_manifest")
    if connection.execute("""SELECT 1 FROM main.exchange_bodies b
            LEFT JOIN main.exchanges e ON e.id=b.id WHERE e.id IS NULL LIMIT 1""").fetchone():
        raise ValueError("orphan_body")
    if connection.execute("""SELECT 1 FROM main.exchange_bodies
            WHERE typeof(req_body) NOT IN ('blob','null') OR typeof(resp_body) NOT IN ('blob','null')
            LIMIT 1""").fetchone():
        raise ValueError("body_storage_class")
    expected, counts = set(), Counter()
    for identity, body, req, resp, req_len, resp_len, req_blob, resp_blob in connection.execute("""
            SELECT e.id,b.id,e.req_len,e.resp_len,length(b.req_body),length(b.resp_body),b.req_blob,b.resp_blob
            FROM main.exchanges e LEFT JOIN main.exchange_bodies b ON b.id=e.id"""):
        if not identity or not body:
            raise ValueError("missing_body")
        for total, inline, digest in ((req, req_len, req_blob), (resp, resp_len, resp_blob)):
            if type(total) is not int or total < 0:
                raise ValueError("unknown_body_length")
            if digest:
                if blobs.get(digest) != total:
                    raise ValueError("external_body_size")
                expected.add((digest, identity))
                counts["external"] += 1
            elif total != (inline or 0):
                raise ValueError("incomplete_inline_body")
            else:
                counts["inline"] += 1
            counts["bytes"] += total
    if refs != expected:
        raise ValueError("dangling_blob_reference")
    return dict(counts)


def _traffic_pin(traffic_files, expected, observed, summary):
    # Never accept a free-standing counts receipt. Reopen the exact settled
    # index and hash the file set on both sides of the relational checks.
    if type(traffic_files) is not tuple or len(traffic_files) != 2:
        raise ValueError("traffic_files_required")
    root, declared = traffic_files
    if file_inventory(root, declared) != summary:
        raise ValueError("traffic_file_drift")
    index = "_index/index.sqlite"
    if index not in declared or declared[index]["kind"] != "sqlite":
        raise ValueError("traffic_index")
    uri = (root / index).as_uri() + "?mode=ro&immutable=1"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN")
        if sqlite_snapshot(db) != observed:
            raise ValueError("traffic_observation")
        counts = traffic_inventory(db, expected, declared)
    if file_inventory(root, declared) != summary:
        raise ValueError("traffic_file_drift")
    return _digest([summary["manifest_sha256"], declared[index]["sha256"], observed, counts])


def seal_inventory(*, source_id, freeze_id, expected, observed, files, pending_writes, traffic_files=None):
    """Bind one controller-attested stopped capture, including the file manifest.

    expected maps store names to independently initialized clean snapshots.
    observed maps store names to (source_id, freeze_id, snapshot) tuples. files
    carries the same tuple shape around the result of file_inventory. Include
    traffic_files=(trusted_synthetic_root, declared) when traffic is present.
    """
    if (type(source_id) is not str or not _ID.fullmatch(source_id)
            or type(freeze_id) is not str or not _ID.fullmatch(freeze_id)
            or type(pending_writes) is not int or pending_writes != 0):
        raise ValueError("unsettled_capture")
    if (set(expected) != set(observed) or not {"history"} <= set(expected) <= {"history", "core", "traffic"}):
        raise ValueError("partial_stores")
    pins = {}
    for store, part in {**observed, "files": files}.items():
        if type(part) is not tuple or len(part) != 3 or part[:2] != (source_id, freeze_id):
            raise ValueError("mixed_capture")
        value = part[2]
        if store == "files":
            if (set(value) != {"counts", "bytes", "duplicate_origins", "manifest_sha256"}
                    or not _HEX.fullmatch(value["manifest_sha256"])
                    or value["counts"].get("sqlite", 0) != int("traffic" in expected)):
                raise ValueError("partial_files")
        else:
            if value["store"] != store or not compare_schema(expected[store], value)["matches"]:
                raise ValueError("schema_drift")
            assert_declarations(value)
        pins[store] = _digest(value)
    if "traffic" in expected:
        pins["bodies"] = _traffic_pin(traffic_files, expected["traffic"], observed["traffic"][2], files[2])
    elif traffic_files is not None or files[2]["counts"].get("external_blob", 0):
        raise ValueError("unbound_traffic")
    return _digest({"source": source_id, "freeze": freeze_id, "pins": pins})
