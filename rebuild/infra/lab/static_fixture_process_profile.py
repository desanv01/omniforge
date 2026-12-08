"""Default-off fixed benign PE stream boundary; no process acquisition API.

Caller owns all streams and the external deadline/pipe/process custodian. Reading
EOF or writing a pipe can block; this module supplies no native isolation.
"""
from dataclasses import dataclass, field
import hashlib
import struct
import sys

from infra.lab.static_fixture_lab import FIXTURE_SHA256, fixture_bytes
from infra.native.pe_inventory_cli import report


REQUEST_MAGIC = b'OFSLREQ1'
RESPONSE_MAGIC = b'OFSLRES1'
HEADER_BYTES = 44  # magic8, big-endian uint32 length, raw SHA256 digest32
INPUT_BYTES = 1024
MAX_METADATA_BYTES = 16384
OPT_IN = '--fixed-benign-static-fixture'
REFUSED = b'static_fixture_profile_refused\n'
IO_FAILED = b'static_fixture_profile_io_failed\n'


class ProfileError(ValueError):
    def __init__(self): super().__init__('Fixed benign static fixture refused.')


def _require(value):
    if value is not True: raise ProfileError()


def _frame(magic, raw):
    return magic + struct.pack('>I', len(raw)) + hashlib.sha256(raw).digest() + raw


def request_frame():
    """Only one fixed request can be built. No path, fixture or argument intake."""
    raw = fixture_bytes()
    _require(type(raw) is bytes and len(raw) == INPUT_BYTES
        and hashlib.sha256(raw).hexdigest() == FIXTURE_SHA256)
    return _frame(REQUEST_MAGIC, raw)


def _exact(stream, size):
    output = bytearray()
    while len(output) < size:
        wanted = size - len(output)
        part = stream.read(wanted)
        _require(type(part) is bytes and 0 < len(part) <= wanted)
        output.extend(part)
    return bytes(output)


@dataclass(frozen=True, slots=True)
class Response:
    input_sha256: str
    metadata_sha256: str
    metadata_bytes: int
    metadata: bytes = field(repr=False)
    frame: bytes = field(repr=False)
    scope: str = 'fixed_benign_fixture_only'
    native_ownership: str = 'unqualified'


def receive(stdin, *, enabled=False):
    """Validate complete frame and actual stream EOF BEFORE parsing/publication.

    No trailing byte, second frame, parser/config/version selector or caller body
    other than the exact fixed digest is accepted. Supplied numbers/flags do not
    attest an enclosing process, current lease, native timeout or trusted sender.
    """
    _require(enabled is True)
    header = _exact(stdin, HEADER_BYTES)
    _require(header[:8] == REQUEST_MAGIC
        and struct.unpack('>I', header[8:12])[0] == INPUT_BYTES
        and header[12:] == bytes.fromhex(FIXTURE_SHA256))
    raw = _exact(stdin, INPUT_BYTES)
    _require(hashlib.sha256(raw).hexdigest() == FIXTURE_SHA256)
    # A real pipe returns b'' only at EOF, not merely when temporarily empty.
    # No metadata is emitted if a delayed trailing byte arrives before EOF.
    tail = stdin.read(1)
    _require(type(tail) is bytes and tail == b'')
    metadata = report(raw)  # Exact shipped passive CLI projection/parser.
    _require(type(metadata) is bytes and 0 < len(metadata) <= MAX_METADATA_BYTES)
    return Response(FIXTURE_SHA256, hashlib.sha256(metadata).hexdigest(),
        len(metadata), metadata, _frame(RESPONSE_MAGIC, metadata))


def _write(stream, raw):
    pending = memoryview(raw)
    while pending:
        count = stream.write(pending)
        _require(type(count) is int and 0 < count <= len(pending))
        pending = pending[count:]
    stream.flush()


def _diagnostic(stream, raw, status):
    try: _write(stream, raw)
    except (OSError, ValueError, TypeError): return 74
    return status


def main(argv=None, *, stdin=None, stdout=None, stderr=None):
    """No CLI path/command arguments. Opt-in enables streams, never native spawn.

    Return0 requires complete response write+flush. Failure may leave a partial
    frame; consumers must reject incomplete frames/nonzero exit/unknown cleanup.
    Borrowed input/output/error streams are never closed or adopted here.
    """
    argv = sys.argv[1:] if argv is None else argv
    if type(argv) is not list or len(argv) != 1 or type(argv[0]) is not str or argv[0] != OPT_IN:
        return 2  # Default refuses before consulting any stream, including stderr.
    stdin = sys.stdin.buffer if stdin is None else stdin
    stdout = sys.stdout.buffer if stdout is None else stdout
    stderr = sys.stderr.buffer if stderr is None else stderr
    try:
        response = receive(stdin, enabled=True)
    except ProfileError:
        return _diagnostic(stderr, REFUSED, 2)
    except (OSError, ValueError, TypeError):
        return _diagnostic(stderr, IO_FAILED, 74)
    try: _write(stdout, response.frame)
    except (OSError, ValueError, TypeError):
        return _diagnostic(stderr, IO_FAILED, 74)
    return 0


if __name__ == '__main__': raise SystemExit(main())
