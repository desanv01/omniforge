"""Benign, in-process PE fixture lifecycle; no executable or network launcher.

Only the fixed invented bytes below are admitted. File identity observations need
an exclusive, stable temporary namespace; they are not a hostile-file sandbox.
"""
from dataclasses import asdict, dataclass
import hashlib
import json
import math
import os
from pathlib import Path
import stat
from struct import pack_into
import tempfile
import time
from uuid import uuid4

from packages.contracts.native import pe_sections


FIXTURE_SHA256 = '6a0bfcd236691bc5137d5a619aace7a9827856d73f9a408de6d36e60058ebb36'
PROFILE = 'omniforge.benign-static-fixture-lab.v1'
MAX_OUTPUT_BYTES = 16384
MAX_LEASES = 4
LEASE_SECONDS = 5.0


class LabError(ValueError):
    def __init__(self): super().__init__('Benign static lab operation refused.')


class LabCancelled(LabError):
    pass


def _require(value):
    if value is not True: raise LabError()


@dataclass(frozen=True, slots=True)
class FixtureManifest:
    fixture: str = 'invented-pe-header-only-v1'
    sha256: str = FIXTURE_SHA256
    size: int = 1024
    parser: str = 'omniforge.pe-sections.v1'
    profile: str = PROFILE


def fixture_bytes():
    """Header geometry plus zero-filled data; no entry point/code/imports.

    Never write these bytes as a program, load them or pass them to a shell.
    The parser's executable characteristic bit is structural metadata only.
    """
    raw = bytearray(1024)
    raw[:2] = b'MZ'
    pack_into('<I', raw, 60, 128)
    raw[128:132] = b'PE\0\0'
    pack_into('<HHIIIHH', raw, 132, 0x14c, 1, 0, 0, 0, 224, 2)
    pack_into('<H', raw, 152, 0x10b)
    pack_into('<II', raw, 184, 4096, 512)
    pack_into('<II', raw, 208, 8192, 512)
    pack_into('<I', raw, 244, 16)
    raw[376:384] = b'.fixture'
    pack_into('<IIII', raw, 384, 64, 4096, 512, 512)
    return bytes(raw)


def resource_profile():
    """Declared bounds and precise isolation limits, not OS enforcement flags."""
    return dict(schema_version=1, profile=PROFILE, input_bytes=1024,
        output_bytes=MAX_OUTPUT_BYTES, leases_per_session=MAX_LEASES,
        lease_seconds=LEASE_SECONDS, output_files_per_lease=1,
        analysis='shipped_passive_pe_sections', process='current_python_process',
        child_processes='not_created', network='no_network_api_used',
        os_network_isolation='unqualified', hard_deadline='unqualified',
        hostile_input_isolation='unqualified', windows_private_acl='unqualified',
        payload_execution='not_performed', reset='owned_output_only_no_secure_erasure')


def _admit(manifest, raw):
    _require(type(manifest) is FixtureManifest and type(raw) is bytes)
    for name in ('fixture', 'sha256', 'parser', 'profile'):
        _require(type(getattr(manifest, name)) is str)
    _require(type(manifest.size) is int and manifest == FixtureManifest()
        and len(raw) == 1024 and hashlib.sha256(raw).hexdigest() == FIXTURE_SHA256)


def _stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _node(path, directory=False):
    info = path.lstat()
    _require(not (getattr(info, 'st_file_attributes', 0) & 0x400)
        and (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode))
        and info.st_ino > 0)
    if not directory: _require(info.st_nlink == 1 and info.st_size <= MAX_OUTPUT_BYTES)
    return info


def _canonical_created_root(path):
    """Canonicalize only the same newly created directory, never adopt an alias.

    Windows temporary parents may use a short path spelling. Check both names
    against the original native identity before retaining the resolved spelling.
    This still requires an exclusive stable namespace, not hostile-race immunity.
    """
    before = _node(path, True)
    resolved = path.resolve(strict=True)
    actual = _node(resolved, True)
    after = _node(path, True)
    identity = before.st_dev, before.st_ino
    _require(identity == (actual.st_dev, actual.st_ino) == (after.st_dev, after.st_ino))
    return resolved, identity


@dataclass(frozen=True, slots=True)
class Lease:
    session: str
    generation: int
    nonce: str
    deadline: float


@dataclass(frozen=True, slots=True)
class AnalysisReceipt:
    session: str
    generation: int
    lease_nonce: str
    input_sha256: str
    output_sha256: str
    output_bytes: int
    input_unchanged: bool = True
    output_handle_closed: bool = True
    scope: str = 'fixed_benign_fixture_metadata_only'


@dataclass(slots=True)
class _Output:
    fd: int | None = None
    close_attempted: bool = False
    closed: bool = False
    stamp: tuple | None = None


class StaticFixtureLab:
    """One synchronous local owner. Register it before prepare creates a root.

    No concurrent calls, hostile Python mutation, process-tree custody, automatic
    crash adoption or native I/O preemption is supplied by this class.
    """
    def __init__(self, manifest, raw):
        try: _admit(manifest, raw)
        except Exception: raise LabError() from None
        self._manifest, self._raw = manifest, raw
        self.session = uuid4().hex
        self.root = self._root_identity = None
        self.phase = 'registered'
        self.prepare_attempted = self.close_attempted = self.busy = False
        self._generation = 0
        self._lease = self._output = self._path = self._receipt = None
        self._cancelled = False

    def _root_current(self):
        _require(self.root is not None and self.root.resolve(strict=True) == self.root)
        info = _node(self.root, True)
        _require((info.st_dev, info.st_ino) == self._root_identity)
        if os.name == 'posix': _require(info.st_uid == os.geteuid() and not info.st_mode & 0o077)

    def _entries(self):
        self._root_current()
        with os.scandir(self.root) as entries:
            names = []
            for entry in entries:
                names.append(entry.name)
                _require(len(names) <= 1)
        return names

    def prepare(self):
        _require(not self.prepare_attempted and not self.close_attempted and self.phase == 'registered')
        self.prepare_attempted, self.phase = True, 'preparing'
        try:
            # mkdtemp exclusively creates one fresh directory; no existing path is adopted.
            self.root = Path(tempfile.mkdtemp(prefix='omniforge-static-lab-')).absolute()
            self.root, self._root_identity = _canonical_created_root(self.root)
            _require(self._entries() == [])
            self.phase = 'ready'
        except BaseException as error:
            self.phase = 'held'
            if not isinstance(error, Exception): raise
            raise LabError() from None

    def begin(self):
        _require(not self.busy and not self.close_attempted and self.phase == 'ready'
            and self._lease is None and self._generation < MAX_LEASES)
        try:
            _admit(self._manifest, self._raw)
            _require(self._entries() == [])
            now = time.monotonic()
            _require(type(now) is float and math.isfinite(now))
            self._generation += 1
            self._lease = Lease(self.session, self._generation, uuid4().hex, now + LEASE_SECONDS)
            self._cancelled, self._receipt, self.phase = False, None, 'leased'
            return self._lease
        except Exception: raise LabError() from None

    def _current(self, lease):
        _require(lease is not None and lease is self._lease and not self.close_attempted)

    def cancel(self, lease):
        self._current(lease)
        _require(self.phase in ('leased', 'running'))
        self._cancelled = True

    def _checkpoint(self, lease, cancelled):
        self._current(lease)
        self._root_current()
        answer = cancelled()  # Trusted cooperative control; never an authority grant.
        _require(type(answer) is bool)
        self._current(lease)
        if answer or self._cancelled: raise LabCancelled()
        _require(time.monotonic() < lease.deadline)

    def _close_output(self):
        record = self._output
        if record is None: return
        if record.fd is not None and not record.close_attempted:
            record.close_attempted = True
            os.close(record.fd)
            record.closed = True
        _require(record.fd is not None and record.closed)

    def analyze(self, lease, *, cancelled=lambda: False):
        self._current(lease)
        _require(not self.busy and self.phase == 'leased' and callable(cancelled))
        self.busy, self.phase = True, 'running'
        failed = was_cancelled = False
        control = None
        wire = None
        try:
            self._checkpoint(lease, cancelled)
            _admit(self._manifest, self._raw)
            inventory = pe_sections.inventory(self._raw)
            _require(inventory.schema == self._manifest.parser and inventory.image_sha256 == FIXTURE_SHA256)
            self._checkpoint(lease, cancelled)
            wire = (json.dumps(dict(schema_version=1, profile=PROFILE, session=self.session,
                generation=lease.generation, lease_nonce=lease.nonce, inventory=asdict(inventory),
                execution='not_performed', authenticity='unverified', safety_verdict='not_established'),
                ensure_ascii=True, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode('ascii')
            _require(len(wire) <= MAX_OUTPUT_BYTES and self._entries() == [])
            self._checkpoint(lease, cancelled)
            self._path = self.root / ('inventory-' + lease.nonce + '.json')
            self._output = _Output()  # Persistent record BEFORE any allocation attempt.
            flags = os.O_CREAT | os.O_EXCL | os.O_RDWR | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NOFOLLOW', 0)
            self._output.fd = os.open(self._path, flags, 0o600)
            opened = os.fstat(self._output.fd)
            _require(_stamp(opened) == _stamp(_node(self._path)))
            pending = memoryview(wire)
            while pending:
                self._checkpoint(lease, cancelled)
                count = os.write(self._output.fd, pending)
                _require(type(count) is int and 0 < count <= len(pending))
                pending = pending[count:]
            os.fsync(self._output.fd)
            os.lseek(self._output.fd, 0, os.SEEK_SET)
            chunks, size = [], 0
            while size <= MAX_OUTPUT_BYTES:
                self._checkpoint(lease, cancelled)
                chunk = os.read(self._output.fd, min(4096, MAX_OUTPUT_BYTES + 1 - size))
                if not chunk: break
                size += len(chunk); chunks.append(chunk)
            _require(b''.join(chunks) == wire)
            self._checkpoint(lease, cancelled)
        except BaseException as error:
            failed, was_cancelled = True, isinstance(error, LabCancelled)
            if not isinstance(error, Exception): control = error
        finally:
            # Stamp and close are independent attempts; a failed observation never skips close.
            if self._output is not None and self._output.fd is not None:
                try:
                    self._output.stamp = _stamp(os.fstat(self._output.fd))
                except BaseException as error:
                    failed = True
                    if control is None and not isinstance(error, Exception): control = error
            try: self._close_output()
            except BaseException as error:
                failed = True
                if control is None and not isinstance(error, Exception): control = error
        if not failed:
            try:
                self._root_current()
                _require(self._output is not None and self._output.closed
                    and _stamp(_node(self._path)) == self._output.stamp)
                self._checkpoint(lease, cancelled)
            except BaseException as error:
                failed, was_cancelled = True, isinstance(error, LabCancelled)
                if not isinstance(error, Exception): control = error
        self.busy = False
        if failed:
            self.phase = 'cancelled' if was_cancelled or control is not None else 'failed'
            if control is not None: raise control
            if was_cancelled: raise LabCancelled()
            raise LabError()
        self.phase = 'complete'
        self._receipt = AnalysisReceipt(self.session, lease.generation, lease.nonce,
            FIXTURE_SHA256, hashlib.sha256(wire).hexdigest(), len(wire))
        return self._receipt

    def result(self, lease):
        self._current(lease)
        _require(not self.busy and self.phase == 'complete' and self._receipt is not None)
        try:
            self._checkpoint(lease, lambda: False)
            _require(_stamp(_node(self._path)) == self._output.stamp)
            return self._receipt
        except Exception: raise LabError() from None

    def _clear(self):
        names = self._entries()
        if self._output is None:
            _require(self._path is None and names == [])
        else:
            _require(self._output.closed and self._output.stamp is not None and self._path is not None
                and names == [self._path.name] and _stamp(_node(self._path)) == self._output.stamp)
            self._path.unlink()  # Only exact owned, closed, unchanged file; never recursive.
            _require(self._entries() == [])
        self._output = self._path = self._receipt = None

    def _reset(self, lease, allowed):
        self._current(lease)
        _require(not self.busy and self.phase in allowed)
        self._lease, self.phase = None, 'resetting'  # Invalidate before cleanup, even on failure.
        try:
            self._clear()
            _admit(self._manifest, self._raw)
            self.phase = 'ready'
            return dict(output_absent=True, input_unchanged=True, prior_generation=lease.generation)
        except BaseException as error:
            self.phase = 'held'
            if not isinstance(error, Exception): raise
            raise LabError() from None

    def reset(self, lease): return self._reset(lease, ('leased', 'complete'))

    def recover(self, lease):
        """Recover this retained failed/cancelled object only; no crash-state adoption."""
        return self._reset(lease, ('failed', 'cancelled'))

    def close(self):
        if self.busy:
            self._cancelled = True  # Defer file operations until analyze unwinds.
            return False
        if self.close_attempted: return self.phase == 'closed'
        self.close_attempted, self._lease = True, None
        try:
            if self.root is not None:
                self._clear()
                self._root_current()
                self.root.rmdir()  # Empty, identified session only; no shutil/rmtree.
            else: _require(not self.prepare_attempted)
            self.phase = 'closed'
            return True
        except BaseException as error:
            self.phase = 'held'
            if not isinstance(error, Exception): raise
            return False
