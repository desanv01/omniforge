"""Fixed optional aggregate verifier for one already-admitted local projection.

This file is also the isolated child entry. It imports only the standard
library until a closed request has passed admission. No paths, field names,
source text, labels, credentials, options or SQL are accepted from the caller.
The parent owns interpreter and extension provenance, process isolation,
wall and resident memory limits, cancellation, pipe caps and positive exit.
DuckDB's memory setting alone cannot bound process memory.
"""
from collections import Counter
from hashlib import sha256
import json
import re
import sys


VERSION = "2.0.1"
ARGUMENT = "--fixed-local-aggregate-v1"
MAX_INPUT = 262144
MAX_OUTPUT = 2048
MAX_ROWS = 1000
_REFERENCE = "omniforge.local-aggregate-reference.v1"
_SCHEMA = "omniforge.local-aggregate-verification.v1"
_COUNTS = ("accepted", "filtered", "unknown", "no_match")
_CONFIG = {
    "threads": "1",
    "memory_limit": "64MiB",
    "temp_directory": "",
    "max_temp_directory_size": "0B",
    "autoinstall_known_extensions": "false",
    "autoload_known_extensions": "false",
    "allow_unsigned_extensions": "false",
    "allow_community_extensions": "false",
    "allow_persistent_secrets": "false",
}
# 2.0.1 rejects a temp-directory override after access is disabled, and
# enable_progress_bar is connection-local. Admit no row before lockdown.
_DISABLE_ACCESS = "SET enable_external_access = false"
_DISABLE_PROGRESS = "SET enable_progress_bar = false"
_LOCK = "SET lock_configuration = true"
_SETTINGS = """SELECT version(), current_setting('threads'), current_setting('memory_limit'),
    current_setting('temp_directory'), current_setting('max_temp_directory_size'),
    current_setting('enable_external_access'), current_setting('autoinstall_known_extensions'),
    current_setting('autoload_known_extensions'), current_setting('allow_unsigned_extensions'),
    current_setting('allow_community_extensions'), current_setting('allow_persistent_secrets'),
    current_setting('enable_progress_bar'), current_setting('lock_configuration')"""
_CREATE = """CREATE TABLE admitted (
    ordinal USMALLINT PRIMARY KEY, disposition VARCHAR NOT NULL, group_sha256 VARCHAR)"""
_INSERT = "INSERT INTO admitted VALUES (?, ?, ?)"
_READBACK = """SELECT ordinal, disposition, group_sha256 FROM admitted
    ORDER BY ordinal LIMIT 1001"""
_TOTALS = """SELECT count(*), count(*) FILTER (WHERE disposition='matched'),
    count(*) FILTER (WHERE disposition='unknown'), count(*) FILTER (WHERE disposition='no_match')
    FROM admitted"""
_GROUPS = """SELECT group_sha256, count(*) AS n FROM admitted
    WHERE disposition='matched' GROUP BY group_sha256
    ORDER BY n DESC, group_sha256 ASC NULLS LAST LIMIT 1001"""


class AggregateError(ValueError):
    """Fixed parent-side errors without parser, backend or source diagnostics."""


def _encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def _hash(value):
    return sha256(_encode(value)).hexdigest()


PROFILE_SHA256 = _hash([_SCHEMA, VERSION, MAX_INPUT, MAX_OUTPUT, MAX_ROWS, _CONFIG,
                        _DISABLE_ACCESS, _DISABLE_PROGRESS, _LOCK, _SETTINGS,
                        _CREATE, _INSERT, _READBACK, _TOTALS, _GROUPS])


def _require(condition):
    if not condition:
        raise AggregateError("invalid_aggregate_reference")


def _fields(value, keys):
    _require(type(value) is dict and len(value) == len(keys)
             and all(type(k) is str and len(k) <= 32 for k in value) and value.keys() == set(keys))


def _sha(value):
    return type(value) is str and len(value) == 64 and re.fullmatch("[0-9a-f]{64}", value) is not None


def _projection(value):
    """Check original ordinals and independently rebuild the entire first-party tally."""
    _fields(value, ("schema", "grouped", "rows", "expected"))
    grouped = value["grouped"]
    _require(type(value["schema"]) is str and value["schema"] == _REFERENCE and type(grouped) is bool)
    rows, expected = value["rows"], value["expected"]
    _require(type(rows) is list and len(rows) <= MAX_ROWS)
    _fields(expected, (*_COUNTS, "groups"))
    admitted, counts, groups = [], Counter(), Counter()
    for i, row in enumerate(rows):
        _fields(row, ("ordinal", "disposition", "group_sha256"))
        ordinal, state, group = row["ordinal"], row["disposition"], row["group_sha256"]
        _require(type(ordinal) is int and ordinal == i and type(state) is str
                 and state in ("matched", "no_match", "unknown")
                 and (group is None or grouped and _sha(group)))
        admitted.append({"ordinal": i, "disposition": state, "group_sha256": group})
        counts[state] += 1
        if grouped and state == "matched":
            groups[group] += 1
    ordered = sorted(groups, key=lambda key: (-groups[key], key is None, key or ""))
    rebuilt = {"accepted": len(admitted), "filtered": counts["matched"],
               "unknown": counts["unknown"], "no_match": counts["no_match"],
               "groups": [{"group_sha256": key, "count": groups[key]} for key in ordered]}
    for name in _COUNTS:
        _require(type(expected[name]) is int and expected[name] == rebuilt[name])
    retained = expected["groups"]
    _require(type(retained) is list and len(retained) == len(ordered))
    for item, key in zip(retained, ordered, strict=True):
        _fields(item, ("group_sha256", "count"))
        _require((item["group_sha256"] is None or _sha(item["group_sha256"]))
                 and item["group_sha256"] == key and type(item["count"]) is int
                 and item["count"] == groups[key])
    return {"schema": _REFERENCE, "rows": admitted, "grouped": grouped, "expected": rebuilt}


def request_bytes(reference: dict, *, reference_sha256: str) -> bytes:
    """Parent: pin the complete reference to the independently retained preview."""
    raw = _encode(_projection(reference))
    _require(_sha(reference_sha256) and sha256(raw).hexdigest() == reference_sha256
             and len(raw) < MAX_INPUT)
    return raw + b"\n"


def _decode(request):
    _require(type(request) is bytes and 0 < len(request) <= MAX_INPUT)
    try:
        value = json.loads(request.decode("ascii"))
    except (ValueError, RecursionError):
        value = None
    projection = _projection(value)
    # The sole canonical wire also rejects duplicate keys, unexpected trailing
    # input, ambiguous number spellings and incomplete or extra frames.
    _require(_encode(projection) + b"\n" == request)
    return projection


def _receipt(projection):
    expected = projection["expected"]
    result = {"schema": _SCHEMA, "engine": "duckdb", "version": VERSION,
              "profile_sha256": PROFILE_SHA256, "reference_sha256": _hash(projection),
              "grouped": projection["grouped"], **{k: expected[k] for k in _COUNTS},
              "group_count": len(expected["groups"]), "groups_sha256": _hash(expected["groups"]),
              "matched": True, "closed": True}
    return result


def verify_output(request: bytes, response: bytes) -> dict:
    """Parent: compare exact bytes only after successful exit and confirmed cleanup."""
    expected = _receipt(_decode(request))
    if (type(response) is not bytes or len(response) > MAX_OUTPUT
            or response != _encode(expected) + b"\n"):
        raise AggregateError("aggregate_output_mismatch")
    return expected


def _native():
    import _duckdb
    return _duckdb


def _settings(conn):
    rows = conn.execute(_SETTINGS).fetchall()
    if type(rows) is not list or len(rows) != 1 or type(rows[0]) is not tuple or len(rows[0]) != 13:
        return False
    version, threads, memory, temporary, swap, *controls = rows[0]
    return (type(version) is str and version == "v" + VERSION
            and type(threads) is int and threads == 1
            and type(memory) is str and re.fullmatch(r"64(?:\.0+)? MiB", memory) is not None
            and type(temporary) is str and temporary == ""
            and type(swap) is str and re.fullmatch(r"0(?:\.0+)? (?:B|bytes)", swap) is not None
            and all(v is False for v in controls[:-1]) and controls[-1] is True)


def _exact(rows, expected):
    # Python normally accepts True == 1. Require exact database scalar types.
    return (type(rows) is list and len(rows) == len(expected)
            and all(type(row) is tuple and len(row) == len(wanted)
                    and all(type(v) is type(w) and v == w for v, w in zip(row, wanted, strict=True))
                    for row, wanted in zip(rows, expected, strict=True)))


def _compare(conn, projection):
    conn.execute(_DISABLE_ACCESS)
    conn.execute(_DISABLE_PROGRESS)
    conn.execute(_LOCK)
    if not _settings(conn):
        return 4
    rows = [(v["ordinal"], v["disposition"], v["group_sha256"]) for v in projection["rows"]]
    expected = projection["expected"]
    conn.execute(_CREATE)
    if rows:
        conn.executemany(_INSERT, rows)
    if not _exact(conn.execute(_READBACK).fetchall(), rows):
        return 5
    totals = [tuple(expected[k] for k in _COUNTS)]
    if not _exact(conn.execute(_TOTALS).fetchall(), totals):
        return 5
    if projection["grouped"]:
        groups = [(v["group_sha256"], v["count"]) for v in expected["groups"]]
        if not _exact(conn.execute(_GROUPS).fetchall(), groups):
            return 5
    return 0 if _settings(conn) else 4


def _run(source, destination):
    try:
        request = source.read(MAX_INPUT + 1)
        if type(request) is not bytes or len(request) > MAX_INPUT or source.read(1) != b"":
            return 2
        projection = _decode(request)
    except Exception:
        return 2
    try:
        module = _native()
        if type(module.__version__) is not str or module.__version__ != VERSION:
            return 3
        conn = module.connect(database=":memory:", config=_CONFIG.copy())
    except Exception:
        return 3
    try:
        try:
            code = _compare(conn, projection)
        except Exception:
            code = 4
    finally:
        try:
            if conn.close() is not None:
                code = 6
        except Exception:
            code = 6
    if code:
        return code
    try:
        wire = _encode(_receipt(projection)) + b"\n"
        if len(wire) > MAX_OUTPUT or destination.write(wire) != len(wire):
            return 7
        destination.flush()
    except Exception:
        return 7
    return 0


def main():
    if (sys.argv[1:] != [ARGUMENT] or not sys.flags.isolated or not sys.flags.ignore_environment
            or not sys.flags.safe_path or not sys.flags.dont_write_bytecode):
        return 2
    return _run(sys.stdin.buffer, sys.stdout.buffer)


if __name__ == "__main__":
    raise SystemExit(main())
