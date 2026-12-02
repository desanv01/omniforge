"""Selected owned diagnostic fixture snapshot; no path discovery or tailing."""
from dataclasses import dataclass
from datetime import timedelta
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat

from infra.detection import marker_coverage
from packages.contracts.detection import event_provenance

FILENAME = 'diagnostic.ndjson'
SOURCE = 'owned-local-marker-fixture-v1'
MAPPING = 'synthetic-marker-v1'
MAX_BYTES = 1024 * 1024
MAX_MARKERS = 100


class FeedError(ValueError):
    """Fixed diagnostic without paths, event content or underlying exception."""


@dataclass(frozen=True, slots=True)
class Stamp:
    device: int
    inode: int
    size: int
    mtime_ns: int
    ctime_ns: int


@dataclass(frozen=True, slots=True)
class Selection:
    root: str
    root_identity: tuple[int, int]
    file: Stamp


def _stamp(info):
    if (not stat.S_ISREG(info.st_mode) or info.st_ino <= 0
            or getattr(info, 'st_file_attributes', 0) & 0x400
            or not 0 < info.st_size <= MAX_BYTES or info.st_nlink != 1):
        raise FeedError('local_marker_feed_refused')
    return Stamp(info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _root(root):
    if (os.name not in ('nt', 'posix') or type(root) is not str or len(root) > 1024
            or not Path(root).is_absolute()):
        raise FeedError('local_marker_feed_refused')
    path = Path(root)
    # Refuse aliases/reparse traversal in the explicitly selected root path.
    if path.resolve(strict=True) != path:
        raise FeedError('local_marker_feed_refused')
    for component in (path, *path.parents):
        info = component.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 0x400:
            raise FeedError('local_marker_feed_refused')
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_ino <= 0:
        raise FeedError('local_marker_feed_refused')
    return (info.st_dev, info.st_ino)


def _safe(operation):
    failed = False
    try:
        return operation()
    except (OSError, ValueError, TypeError, AttributeError, OverflowError, RecursionError):
        failed = True
    if failed:
        raise FeedError('local_marker_feed_refused')


def select(root):
    """Pin only the fixed leaf at an explicitly caller-owned synthetic root."""
    def operation():
        root_id = _root(root)
        selected = _stamp((Path(root) / FILENAME).lstat())
        if _root(root) != root_id:
            raise FeedError('local_marker_feed_refused')
        return Selection(root, root_id, selected)
    return _safe(operation)


def snapshot(selection, *, start, end, expected_marker_ids):
    """Read one bounded generation, return safe integrity/coverage metadata only.

    Caller attests fixture-root ownership; this is not an ACL or source-authenticity
    attestation. No fallback to another path or later file generation is allowed.
    """
    return _safe(lambda: _snapshot(selection, start, end, expected_marker_ids))


def _snapshot(selection, start, end, expected):
    if type(selection) is not Selection or type(selection.file) is not Stamp:
        raise FeedError('local_marker_feed_refused')
    root, root_id, pinned = selection.root, selection.root_identity, selection.file
    if (type(root_id) is not tuple or len(root_id) != 2
            or any(type(value) is not int or value < 0 for value in root_id)
            or any(type(value) is not int or value < 0 for value in
                   (pinned.device, pinned.inode, pinned.size, pinned.mtime_ns, pinned.ctime_ns))
            or not 0 < pinned.size <= MAX_BYTES or pinned.inode == 0):
        raise FeedError('local_marker_feed_refused')
    start_time = event_provenance._timestamp(start, role='window', optional=False).utc
    end_time = event_provenance._timestamp(end, role='window', optional=False).utc
    if end_time < start_time or end_time - start_time > timedelta(days=1):
        raise FeedError('local_marker_feed_refused')
    if type(expected) is not tuple or not 1 <= len(expected) <= MAX_MARKERS:
        raise FeedError('local_marker_feed_refused')
    for identity in expected:
        if type(identity) is not str or re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,99}', identity) is None:
            raise FeedError('local_marker_feed_refused')
    if len(set(expected)) != len(expected):
        raise FeedError('local_marker_feed_refused')
    leaf = Path(root) / FILENAME
    def check_path():
        if _root(root) != root_id or _stamp(leaf.lstat()) != pinned:
            raise FeedError('local_marker_feed_refused')
    check_path()
    flags = os.O_RDONLY | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NOINHERIT', 0)
    flags |= getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    fd = os.open(str(leaf), flags)
    try:
        if _stamp(os.fstat(fd)) != pinned:
            raise FeedError('local_marker_feed_refused')
        check_path()
        chunks, remaining = [], pinned.size
        while remaining:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                raise FeedError('local_marker_feed_refused')
            chunks.append(chunk)
            remaining -= len(chunk)
        if os.read(fd, 1) or _stamp(os.fstat(fd)) != pinned:
            raise FeedError('local_marker_feed_refused')
        check_path()
        raw = b''.join(chunks)
        # A bounded UTF-8 transport decode only; the shipped import owns parsing.
        request = dict(schema_version=1, source_id=SOURCE, mapping_version=MAPPING,
                       window=dict(start=start, end=end), expected_marker_ids=list(expected),
                       batch_ndjson=raw.decode('utf-8', errors='strict'))
        encoded = marker_coverage.report(json.dumps(request, ensure_ascii=True).encode('ascii'))
        coverage = json.loads(encoded)
        if _stamp(os.fstat(fd)) != pinned:
            raise FeedError('local_marker_feed_refused')
        check_path()
        return dict(schema_version=1, kind='owned_local_marker_snapshot',
                    integrity='verified_selected_generation', input_sha256=sha256(raw).hexdigest(),
                    byte_count=len(raw), coverage_receipt_sha256=sha256(encoded).hexdigest(),
                    coverage=coverage, source_authenticity='caller_declared_fixture',
                    future_changes='not_observed', active_alert='not_established')
    finally:
        os.close(fd)
