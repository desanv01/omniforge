"""Explicit-member local source capture under a POSIX dirfd/no-follow profile."""
from dataclasses import dataclass
import hashlib
import os
import stat

from packages.contracts.source.snapshot import (
    MAX_FILES, MAX_FILE_BYTES, MAX_TOTAL_BYTES, SourceFileInput, SourceSnapshot,
    SourceSnapshotError, SourceTreeRequest, build_source_snapshot,
)


PROFILE = "posix-dirfd-nofollow-v1"
MAX_DIRECTORIES = 128
MAX_DEPTH = 16
MAX_ROOT_DEPTH = 32
MESSAGES = {
    "invalid_manifest": "Supply bounded distinct portable member paths and provenance.",
    "unsupported_profile": "POSIX descriptor-relative no-follow capture is unavailable.",
    "invalid_root": "Select one bounded absolute root without ambiguous components.",
    "directory_limit": "The selected paths exceed the directory descriptor limit.",
    "unsupported_member": "Only single-link regular files on the selected filesystem are supported.",
    "size_limit": "The selected source bytes exceed the fixed capture limits.",
    "source_changed": "Selected source identity or metadata changed during capture.",
    "capture_unavailable": "The selected source cannot be captured under this profile.",
    "cleanup_unconfirmed": "Capture descriptor settlement could not be confirmed.",
}


class SourceCaptureError(ValueError):
    def __init__(self, code, unsettled_descriptors=()):
        self.code = code
        self.unsettled_descriptors = tuple(unsettled_descriptors)
        super().__init__(MESSAGES[code])


@dataclass(frozen=True)
class FileObservation:
    path: str
    device: int
    inode: int
    mode: int
    bytes: int
    modified_ns: int
    changed_ns: int


@dataclass(frozen=True)
class LocalSourceCapture:
    profile: str
    snapshot: SourceSnapshot
    observations: tuple[FileObservation, ...]


def supported_profile():
    return (os.name == "posix"
            and all(hasattr(os, name) for name in ("O_NOFOLLOW", "O_DIRECTORY", "O_CLOEXEC", "O_NONBLOCK"))
            and os.open in os.supports_dir_fd and os.stat in os.supports_dir_fd
            and os.stat in os.supports_follow_symlinks)


def _directory_identity(info):
    return info.st_dev, info.st_ino, info.st_mode


def _file_identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


class _Descriptors:
    def __init__(self):
        self.owned = []
        self.directories = []
        self.files = []

    def directory(self, name, parent=None):
        if len(self.directories) >= MAX_DIRECTORIES:
            raise SourceCaptureError("directory_limit")
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        descriptor = os.open(name, flags, dir_fd=parent)
        self.owned.append(descriptor)
        info = os.fstat(descriptor)
        if not stat.S_ISDIR(info.st_mode):
            raise SourceCaptureError("capture_unavailable")
        self.directories.append((parent, name, descriptor, _directory_identity(info)))
        return descriptor

    def validate(self):
        for parent, name, descriptor, identity in self.directories:
            current = os.fstat(descriptor)
            bound = os.stat(name, dir_fd=parent, follow_symlinks=False)
            if _directory_identity(current) != identity or _directory_identity(bound) != identity:
                raise SourceCaptureError("source_changed")
        for parent, name, descriptor, identity in self.files:
            if (_file_identity(os.fstat(descriptor)) != identity
                    or _file_identity(os.stat(name, dir_fd=parent, follow_symlinks=False)) != identity):
                raise SourceCaptureError("source_changed")

    def close(self):
        unsettled = []
        for descriptor in reversed(self.owned):
            try:
                os.close(descriptor)
            except OSError:
                unsettled.append(descriptor)
        self.owned = unsettled
        if unsettled:
            raise SourceCaptureError("cleanup_unconfirmed", unsettled)


def _admit_manifest(paths, provenance, captured_at_original):
    if type(paths) is not tuple or len(paths) > MAX_FILES:
        raise SourceCaptureError("invalid_manifest")
    empty_hash = hashlib.sha256(b"").hexdigest()
    entries = tuple(SourceFileInput(path, b"", empty_hash, 0) for path in paths)
    try:
        admitted = build_source_snapshot(SourceTreeRequest(
            provenance, entries, captured_at_original=captured_at_original))
    except SourceSnapshotError:
        raise SourceCaptureError("invalid_manifest") from None
    if any(len(member.path.split("/")) > MAX_DEPTH for member in admitted.files):
        raise SourceCaptureError("invalid_manifest")
    return admitted


def _root_parts(root):
    if type(root) is not str or not root.startswith("/") or "\x00" in root:
        raise SourceCaptureError("invalid_root")
    try:
        encoded = root.encode("utf-8")
    except UnicodeError:
        raise SourceCaptureError("invalid_root") from None
    if len(encoded) > 4096:
        raise SourceCaptureError("invalid_root")
    parts = [] if root == "/" else root[1:].split("/")
    if len(parts) > MAX_ROOT_DEPTH or any(part in ("", ".", "..") for part in parts):
        raise SourceCaptureError("invalid_root")
    return parts


def _read_member(owner, parent, name, root_device, remaining):
    before = os.stat(name, dir_fd=parent, follow_symlinks=False)
    if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
            or before.st_dev != root_device):
        raise SourceCaptureError("unsupported_member")
    if before.st_size > MAX_FILE_BYTES or before.st_size > remaining or before.st_size < 0:
        raise SourceCaptureError("size_limit")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK | getattr(os, "O_NOCTTY", 0)
    descriptor = os.open(name, flags, dir_fd=parent)
    owner.owned.append(descriptor)
    identity = _file_identity(before)
    if _file_identity(os.fstat(descriptor)) != identity:
        raise SourceCaptureError("source_changed")
    owner.files.append((parent, name, descriptor, identity))
    chunks, total = [], 0
    while True:
        chunk = os.read(descriptor, min(65536, before.st_size - total + 1))
        if not chunk:
            break
        if total + len(chunk) > before.st_size:
            raise SourceCaptureError("source_changed")
        chunks.append(chunk)
        total += len(chunk)
    if total != before.st_size or _file_identity(os.fstat(descriptor)) != identity:
        raise SourceCaptureError("source_changed")
    return b"".join(chunks), before


def capture_source(root, paths, provenance, *, captured_at_original=None):
    """Read only explicit members, validate retained bindings, then close all fds."""
    admitted = _admit_manifest(paths, provenance, captured_at_original)
    if not supported_profile():
        raise SourceCaptureError("unsupported_profile")
    parts = _root_parts(root)
    owner = _Descriptors()
    try:
        root_fd = owner.directory("/")
        for part in parts:
            root_fd = owner.directory(part, root_fd)
        root_device = os.fstat(root_fd).st_dev
        directories = {(): root_fd}
        entries, observations, total = [], [], 0
        for member in admitted.files:
            components = member.path.split("/")
            prefix = ()
            parent = root_fd
            for part in components[:-1]:
                prefix += (part,)
                if prefix not in directories:
                    directory = owner.directory(part, parent)
                    if os.fstat(directory).st_dev != root_device:
                        raise SourceCaptureError("unsupported_member")
                    directories[prefix] = directory
                parent = directories[prefix]
            payload, info = _read_member(owner, parent, components[-1], root_device, MAX_TOTAL_BYTES - total)
            total += len(payload)
            entries.append(SourceFileInput(member.path, payload, hashlib.sha256(payload).hexdigest(),
                                           len(payload), executable=bool(info.st_mode & 0o111)))
            observations.append(FileObservation(member.path, info.st_dev, info.st_ino, info.st_mode,
                                                info.st_size, info.st_mtime_ns, info.st_ctime_ns))
        snapshot = build_source_snapshot(SourceTreeRequest(
            admitted.provenance.to_model(), tuple(entries),
            captured_at_original=admitted.capture.captured_at_original))
        owner.validate()
        return LocalSourceCapture(PROFILE, snapshot, tuple(observations))
    except OSError:
        raise SourceCaptureError("capture_unavailable") from None
    finally:
        owner.close()
