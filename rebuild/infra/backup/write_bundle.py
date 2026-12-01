"""Produce the supplied backup wire only after private staging is fully settled."""
import tempfile

from infra.backup import verify_bundle as receiver
from packages.contracts.backup import manifest as backup


MESSAGES = {
    "invalid_input": "Supply a valid backup manifest and matching bounded member streams.",
    "staging_failure": "Private backup bundle staging could not be completed and settled.",
    "sink_failure": "The caller-owned backup bundle sink could not be written completely.",
}


class BackupBundleWriteError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(MESSAGES[code])


def _manifest(value):
    if (type(value) is not backup.BackupManifest or type(value.schema_version) is not int
            or value.schema_version != 1):
        raise ValueError()
    admitted = backup._build(value.backup_id, value.snapshot_id, value.provenance, value.members)
    if value != admitted:
        raise ValueError()
    return admitted


class _Stage:
    def __init__(self, stream):
        self.stream = stream
        self.total = 0
        self.failed = False

    def chunks(self, chunks, declared_size):
        size = count = 0
        for chunk in chunks:
            count += 1
            if (type(chunk) is not bytes or len(chunk) > backup.MAX_CHUNK_BYTES
                    or count > backup.MAX_CHUNKS_PER_MEMBER):
                raise ValueError()
            size += len(chunk)
            self.total += len(chunk)
            if size > declared_size or self.total > backup.MAX_TOTAL_BYTES:
                raise ValueError()
            try:
                receiver._write(self.stream, chunk)
            except Exception:
                self.failed = True
                raise OSError() from None
            yield chunk


def _replay(payload, start, size):
    for offset in range(start, start + size, backup.MAX_CHUNK_BYTES):
        yield payload[offset:min(offset + backup.MAX_CHUNK_BYTES, start + size)]


def write_bundle(manifest, streams, sink):
    """Return the shipped integrity receipt after writing one complete wire bundle.

    Streams and sink remain caller-owned. No acquisition or durable publication
    occurs. Staging disk and replay payload are each bounded to MAX_TOTAL_BYTES;
    all staging reads and close complete before any external write. Sink failures
    can leave a partial stream. Snapshot consistency, credentials, persistence and
    restore remain unverified even when byte integrity matches.
    """
    try:
        admitted = _manifest(manifest)
        if (type(streams) is not tuple or len(streams) > backup.MAX_MEMBERS
                or any(type(item) is not backup.SuppliedStream for item in streams)):
            raise ValueError()
        header = receiver._canonical({"schema_version": 1, "kind": "backup_integrity_bundle",
                                      "manifest": admitted.metadata()}) + b"\n"
        if len(header) > receiver.MAX_HEADER_BYTES:
            raise ValueError()
    except Exception:
        raise BackupBundleWriteError("invalid_input") from None
    try:
        with tempfile.TemporaryFile(mode="w+b") as temporary:
            stage = _Stage(temporary)
            limits = {member.member_id: member.bytes for member in admitted.members}
            # Lookup occurs lazily, after verify_streams has rejected duplicate,
            # missing and foreign member identities without consuming iterators.
            def staged(item):
                yield from stage.chunks(item.chunks, limits[item.member_id])
            wrapped = tuple(backup.SuppliedStream(item.member_id, staged(item)) for item in streams)
            try:
                receipt = backup.verify_streams(admitted, wrapped)
            except backup.BackupIntegrityError:
                if stage.failed:
                    raise OSError() from None
                raise BackupBundleWriteError("invalid_input") from None
            temporary.flush()
            temporary.seek(0)
            payload = temporary.read(receipt.verified_bytes + 1)
            if type(payload) is not bytes or len(payload) != receipt.verified_bytes:
                raise OSError()
            # Check the actual staged readback, not merely the original iterator
            # chunks: corrupted or incorrectly written staging must not escape.
            replay, offset = [], 0
            for member in admitted.members:
                replay.append(backup.SuppliedStream(member.member_id, _replay(payload, offset, member.bytes)))
                offset += member.bytes
            receipt = backup.verify_streams(admitted, tuple(replay))
            # The context closes the private file before external emission.
    except BackupBundleWriteError:
        raise
    except Exception:
        raise BackupBundleWriteError("staging_failure") from None
    try:
        receiver._write(sink, header)
        view = memoryview(payload)
        for offset in range(0, len(view), backup.MAX_CHUNK_BYTES):
            receiver._write(sink, view[offset:offset + backup.MAX_CHUNK_BYTES])
    except Exception:
        raise BackupBundleWriteError("sink_failure") from None
    return receipt
