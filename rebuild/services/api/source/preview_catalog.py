"""Private, single-writer catalog for committed source preview selections."""
import json
import os
from pathlib import Path
import stat
from tempfile import NamedTemporaryFile
from threading import Lock

from infra.source import verify_bundle
from packages.contracts.source.snapshot import _path_parts
from services.api.source.authorized_preview import _digest, _revision, _uuid
from services.api.source.preview_selection import SourceMemberBinding, _admit_binding


MAX_RECORDS = 32
MAX_BINDING_BYTES = 4096
TRANSIENT_ENTRIES = 0 if os.name == "nt" else 1


class CatalogError(ValueError):
    """Fixed catalog refusal codes without filesystem or source details."""


def _regular(info, predicate):
    return predicate(info.st_mode) and not (
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def _identity(info):
    return info.st_dev, info.st_ino


def _binding_name(case_id, association_id, revision):
    if not _uuid(case_id) or not _uuid(association_id) or not _revision(revision):
        raise CatalogError("invalid_selection_key")
    return f"binding-{case_id.hex}-{association_id.hex}-{revision}.json"


def _snapshot_name(digest):
    if not _digest(digest):
        raise CatalogError("invalid_snapshot_key")
    return f"snapshot-{digest}.json"


def _matches_member(binding, snapshot):
    return (binding.snapshot_sha256 == snapshot.snapshot_sha256
            and any((item.id, item.path, item.sha256, item.bytes) == (
                binding.member_id, binding.member_path, binding.member_sha256, binding.member_bytes,
            ) for item in snapshot.files))


class PreviewCatalog:
    """Read port for a pre-created, reviewed private root with an exclusive owner."""

    def __init__(self, root: Path):
        try:
            if not isinstance(root, Path) or not root.is_absolute() or root.resolve(strict=True) != root:
                raise ValueError()
            info = root.lstat()
            if not _regular(info, stat.S_ISDIR):
                raise ValueError()
        except (OSError, ValueError, RuntimeError):
            raise CatalogError("invalid_catalog_root") from None
        self._root = root
        self._root_id = _identity(info)

    def _check_root(self):
        info = self._root.lstat()
        if (not _regular(info, stat.S_ISDIR) or _identity(info) != self._root_id
                or self._root.resolve(strict=True) != self._root):
            raise CatalogError("catalog_root_changed")

    def _read(self, name, limit):
        self._check_root()
        path = self._root / name
        try:
            before = path.lstat()
        except FileNotFoundError:
            return None
        if not _regular(before, stat.S_ISREG) or not 0 < before.st_size <= limit:
            raise CatalogError("invalid_catalog_file")
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        with os.fdopen(os.open(path, flags), "rb") as handle:
            opened = os.fstat(handle.fileno())
            if not _regular(opened, stat.S_ISREG) or _identity(opened) != _identity(before):
                raise CatalogError("invalid_catalog_file")
            raw = handle.read(limit + 1)
        if len(raw) != before.st_size or len(raw) > limit:
            raise CatalogError("invalid_catalog_file")
        return raw

    def load_snapshot(self, digest):
        name = _snapshot_name(digest)
        try:
            raw = self._read(name, verify_bundle.MAX_INPUT_BYTES)
            if raw is None:
                return None
            snapshot = verify_bundle.verify_snapshot(raw)
            if snapshot.snapshot_sha256 != digest:
                raise ValueError()
            return snapshot
        except (OSError, ValueError, RecursionError, OverflowError) as error:
            if type(error) is CatalogError:
                raise
            raise CatalogError("invalid_catalog_snapshot") from None

    def load_binding(self, case_id, association_id, revision):
        name = _binding_name(case_id, association_id, revision)
        try:
            raw = self._read(name, MAX_BINDING_BYTES)
            if raw is None:
                return None
            binding = _admit_binding(SourceMemberBinding.model_validate_json(raw, strict=True))
            if (binding.model_dump_json().encode("utf-8") != raw
                    or _binding_name(binding.case_id, binding.association_id, binding.association_revision) != name):
                raise ValueError()
            # The binding is the commit marker. A missing/corrupt snapshot must
            # never be treated as an admitted selection.
            snapshot = self.load_snapshot(binding.snapshot_sha256)
            if snapshot is None or not _matches_member(binding, snapshot):
                raise ValueError()
            return binding
        except (OSError, ValueError, RecursionError, OverflowError) as error:
            if type(error) is CatalogError:
                raise
            raise CatalogError("invalid_catalog_binding") from None


class PreviewCatalogPublisher:
    """Use one publisher per private root. Its confirmation port is held by import."""

    def __init__(self, catalog: PreviewCatalog, *, confirm_committed_member):
        if type(catalog) is not PreviewCatalog or not callable(confirm_committed_member):
            raise CatalogError("invalid_catalog_publisher")
        self._catalog = catalog
        self._confirm = confirm_committed_member
        self._lock = Lock()

    def publish(self, binding: SourceMemberBinding, portable_snapshot: bytes):
        """Return the exact admitted record on first publish and idempotent replay."""
        try:
            record = _admit_binding(binding).model_dump_json().encode("utf-8")
            if len(record) > MAX_BINDING_BYTES:
                raise ValueError()
            binding = SourceMemberBinding.model_validate_json(record, strict=True)
            confirmation = SourceMemberBinding.model_validate_json(record, strict=True)
            binding_name = _binding_name(binding.case_id, binding.association_id, binding.association_revision)
            snapshot_name = _snapshot_name(binding.snapshot_sha256)
            parts = _path_parts(binding.member_path, None)
            if any(not part[0].isalnum() for part in parts):
                raise ValueError()
            snapshot = verify_bundle.verify_snapshot(portable_snapshot)
            if not _matches_member(binding, snapshot):
                raise ValueError()
            normalized = verify_bundle._canonical(json.loads(portable_snapshot))
            if len(normalized) > verify_bundle.MAX_INPUT_BYTES:
                raise ValueError()
        except (ValueError, RecursionError, OverflowError):
            raise CatalogError("invalid_catalog_publication") from None

        try:
            with self._lock:
                if self._confirm(confirmation) is not True:
                    raise CatalogError("catalog_publication_denied")
                try:
                    confirmed_record = _admit_binding(confirmation).model_dump_json().encode("utf-8")
                except (ValueError, TypeError):
                    raise CatalogError("catalog_publication_denied") from None
                if confirmed_record != record:
                    raise CatalogError("catalog_publication_denied")
                self._commit(binding_name, snapshot_name, normalized, record)
        except CatalogError:
            raise
        except Exception:
            raise CatalogError("catalog_publication_failed") from None
        return binding

    def _commit(self, binding_name, snapshot_name, snapshot, record):
        catalog = self._catalog
        existing_binding = catalog._read(binding_name, MAX_BINDING_BYTES)
        existing_snapshot = catalog._read(snapshot_name, verify_bundle.MAX_INPUT_BYTES)
        if existing_binding is not None:
            if existing_binding != record:
                raise CatalogError("catalog_binding_conflict")
            if existing_snapshot != snapshot:
                raise CatalogError("invalid_catalog_snapshot")
            return
        if existing_snapshot is not None and existing_snapshot != snapshot:
            raise CatalogError("invalid_catalog_snapshot")
        needed = (2 if existing_snapshot is None else 1) + TRANSIENT_ENTRIES
        if needed > MAX_RECORDS:
            raise CatalogError("catalog_limit")
        with os.scandir(catalog._root) as entries:
            for count, _ in enumerate(entries, 1):
                if count + needed > MAX_RECORDS:
                    raise CatalogError("catalog_limit")
        if existing_snapshot is None:
            self._publish_file(snapshot_name, snapshot)
        self._publish_file(binding_name, record)

    def _publish_file(self, name, raw):
        catalog = self._catalog
        catalog._check_root()
        staged = None
        try:
            with NamedTemporaryFile(dir=catalog._root, prefix="pending-", delete=False) as handle:
                staged = Path(handle.name)
                handle.write(raw)
                handle.flush()
                os.fsync(handle.fileno())
            destination = catalog._root / name
            # Windows rename refuses an existing destination. POSIX rename can
            # replace it, so use a hard link there for the same no-replace rule.
            if os.name == "nt":
                staged.rename(destination)
            else:
                os.link(staged, destination)
        finally:
            if staged is not None:
                staged.unlink(missing_ok=True)
