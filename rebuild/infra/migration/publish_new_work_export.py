"""Publish a verified export without replacing an existing package."""
import hashlib
from io import BytesIO
import os
import stat

from infra.migration import build_new_work_export as producer
from infra.migration import verify_new_work_export as verifier
from packages.contracts.backup import manifest as backup
from packages.contracts.migration import rollback


def _require(condition, category, scope):
    if not condition:
        raise verifier.NewWorkExportError(category, scope)


def _inode(info):
    return info.st_dev, info.st_ino


def _private(info):
    return info.st_uid == os.geteuid() and not (info.st_mode & 0o077)


def _readback(root, final, stage, inventory, expected, *, sync_file):
    try:
        fd = os.open(final, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=root)
    except FileNotFoundError:
        return None
    try:
        initial = os.fstat(fd)
        _require(stat.S_ISREG(initial.st_mode) and _private(initial), "conflict", "published_file")
        if initial.st_nlink != 1:
            alias = os.stat(stage, dir_fd=root, follow_symlinks=False)
            _require(initial.st_nlink == 2 and _inode(alias) == _inode(initial),
                     "conflict", "published_alias")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            receipt = verifier.verify_new_work_export(stream, inventory=inventory, expected=expected)
        if sync_file:
            os.fsync(fd)
        current = os.fstat(fd)
        named = os.stat(final, dir_fd=root, follow_symlinks=False)
        _require(_inode(current) == _inode(named)
                 and (initial.st_size, initial.st_mtime_ns) == (current.st_size, current.st_mtime_ns),
                 "conflict", "published_file")
    finally:
        os.close(fd)
    return receipt


def _stage_and_link(root, stage, final, payload, inventory, expected):
    try:
        fd = os.open(stage, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=root)
    except FileExistsError:
        raise verifier.NewWorkExportError("conflict", "staging_exists") from None
    try:
        try:
            pending = memoryview(payload)
            for _ in range(backup.MAX_CHUNKS_PER_MEMBER):
                if not pending:
                    break
                written = os.write(fd, pending[:backup.MAX_CHUNK_BYTES])
                if not 0 < written <= min(len(pending), backup.MAX_CHUNK_BYTES):
                    raise OSError()
                pending = pending[written:]
            if pending:
                raise OSError()
            os.fsync(fd)
        finally:
            os.close(fd)
        _require(_readback(root, stage, stage, inventory, expected, sync_file=False) is not None,
                 "missing", "staged_file")
        try:
            os.link(stage, final, src_dir_fd=root, dst_dir_fd=root, follow_symlinks=False)
        except FileExistsError:
            pass  # Read and verify the winner without replacing it.
    except BaseException as primary:
        try:
            os.unlink(stage, dir_fd=root)
        except OSError:
            primary.add_note("Export staging cleanup failed")
        raise
    os.unlink(stage, dir_fd=root)


def publish_new_work_export(root_fd, *, package, inventory, expected):
    """Publish under an exclusively controlled private POSIX directory descriptor.

    The caller owns the directory and supplies independently retained pins.
    Exact replays verify existing bytes. A failed publication can leave a
    staged or final file, and a subsequent call never overwrites either.
    """
    _require(os.name == "posix", "unknown", "publication_platform")
    _require(type(root_fd) is int and root_fd >= 0, "unknown", "publication_root")
    _require(type(package) is producer.NewWorkPackage, "unknown", "package")
    admitted, _, pinned = verifier._admit(inventory, expected)
    payload = package.wire
    _require(type(payload) is bytes and len(payload) == pinned.package_bytes
             and type(package.receipt) is rollback.ExportReceipt
             and package.receipt == pinned, "conflict", "package")
    verifier.verify_new_work_export(BytesIO(payload), inventory=admitted, expected=pinned)
    key = hashlib.sha256(pinned.export_id.encode("ascii")).hexdigest()
    final, stage = f"{key}.export", f"{key}.pending"
    try:
        root = os.dup(root_fd)
        try:
            info = os.fstat(root)
            _require(stat.S_ISDIR(info.st_mode) and _private(info), "unknown", "publication_root")
            receipt = _readback(root, final, stage, admitted, pinned, sync_file=True)
            if receipt is None:
                _stage_and_link(root, stage, final, payload, admitted, pinned)
                receipt = _readback(root, final, stage, admitted, pinned, sync_file=True)
            _require(receipt is not None, "missing", "published_file")
            os.fsync(root)
        finally:
            os.close(root)
    except OSError:
        raise verifier.NewWorkExportError("unknown", "publication_io") from None
    return receipt
