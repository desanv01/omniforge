# Supplied backup bundle writer proof

OF-P11-SUPPLIED-BACKUP-BUNDLE-WRITER-A; Worker B; 1 December 2026.
Disposition: focused synthetic callable frozen for Main review. No real backup,
live acquisition, restore or durable publication occurred.

## Exact owned files

Exactly three new sibling paths belong to this delivery:

- `infra/backup/write_bundle.py`: 5198 bytes, SHA-256
  `f4e1da05285e901a4bb42125119a2d7a113c4a0281352591f2b1d7dcf18e07ce`.
- `tests/contracts/backup/test_write_bundle.py`: 12060 bytes, SHA-256
  `144a6813b182a5e79300dfecc7447cb83728fbb0fe4e09bb2cb904ac1d0f6e36`.
- This proof; its final hash is reported separately to avoid self-reference.

The accepted backup manifest and receiving command are unchanged read-only
dependencies. The writer uses normal package imports and reuses their canonical
framing, output writer, declaration admission and `verify_streams` implementation.
No common dependency, lock, runtime, shared source or canonical state was changed.

## Callable and wire

`write_bundle(manifest, streams, sink)` accepts an exact supplied `BackupManifest`,
a tuple of supplied `SuppliedStream` objects with caller-owned chunk iterables,
and a caller-owned binary sink. It returns the shipped immutable integrity receipt
only after output writes and flushes succeed. It does not acquire member bytes or
provide a CLI, backup job, filesystem destination or persistence operation.

The writer rebuilds/adopts the manifest using the existing declaration rules and
requires equality with the admitted declaration and exact schema integer 1. The
receiver's canonical JSON serializer produces the version 1 closed header with
`schema_version: 1`, `kind: backup_integrity_bundle` and complete manifest metadata,
including its digest and unverified claims. Header plus LF must satisfy the shipped
66560-byte framing cap.

The shipped stream verifier rejects missing, duplicate, extra or malformed member
stream identities before consuming iterators. Stream order supplied by the caller
is unrestricted: the verifier consumes canonical member-ID order. Each consumed
immutable byte chunk is written to one private `tempfile.TemporaryFile` and then
yielded to the verifier. The staging wrapper enforces chunk type/size/count,
declared member size and aggregate size before each staging write; the verifier
performs the final exact member size/hash checks. Caller iterator exceptions are
normalized by that verifier; no caller messages or objects enter diagnostics.

After verification, staging is flushed and rewound. The complete bounded payload
is read back, its length is checked, and those actual readback bytes are verified
again with `verify_streams` in canonical member boundaries. This catches staged
corruption as well as input errors. The private file then closes before the first
external sink write. Creation/write/flush/seek/read/corruption/close failure all
produce a fixed staging refusal with zero external emission. The complete replay
buffer is deliberate: retaining it until output avoids staging reads or staging
close failures after external emission begins.

Success writes the canonical header plus LF and raw member bytes in verified
canonical order, with no payload separators or encodings. Empty members consume
zero bytes. Output uses the receiver's partial-write-aware helper, with payload
writes bounded to 64 KiB. The sink remains caller-owned and open; no rollback,
fsync, durable rename or publication is promised.

## Bounds and error boundary

The existing declarations enforce 1–64 members, exactly one database dump,
25 MiB per member, 64 MiB aggregate payload, 64 KiB declaration metadata, portable
unique identities and source roles. Stream chunks are at most 64 KiB, with at most
4096 chunks per member including empty chunks. The staging file contains payload
only and never exceeds the 64 MiB aggregate cap. The replay buffer contains at
most 64 MiB; its bounded read requests expected size plus one probe byte. Readback
verification adds at most one 64 KiB replay chunk at a time. Header, metadata,
Python allocation overhead and caller-owned inputs are additional bounded storage;
the 64 MiB replay payload is not a claim of a 64 MiB total process RSS limit.

`BackupBundleWriteError` has fixed codes/messages: `invalid_input`,
`staging_failure`, `sink_failure`. No exception or input text is interpolated, and
exception context is suppressed. Sink errors can leave a partial header/payload
or complete but unacknowledged stream. The caller must discard incomplete output
and require successful return plus subsequent independent integrity verification.
There is no success receipt on a sink error. Caller streams are neither retried
nor explicitly closed; temporary resources are settled through their context.

Snapshot consistency, credentials, persistence and restore remain unverified.
The returned shipped receipt marks consistency, credentials and restore
`unverified`; persistence is not an assertion in that receipt. Staging completion
is private temporary settlement only, not a backup retention/publication promise.
Integrity against a supplied declaration does not authenticate origin or database
contents. No archive member filenames are opened or extracted.

## Actual focused synthetic evidence

Installed interpreter observed: Python 3.11.15 MSC v.1944 64 bit AMD64,
`Windows-10-10.0.26300-SP0`, Pydantic 2.14.1. No installation occurred.

One execution from sibling `omniforge-rebuild`:

```text
C:/Users/Dv/Desktop/OmniForge/analysis/coordination/scheduler-runtime/venv/Scripts/python.exe -B -X faulthandler -m unittest discover -s tests/contracts/backup -p test_write_bundle.py -f -v
```

Receipt `766f10`: **exit 0, 8 tests passed in 0.832s**, no skips, no failed run or
rerun. The original manifest and receiving-command suites were not rerun.

Coverage includes:

- Binary NUL/non-UTF-8/CR/LF/0x1a and empty members; unordered stream input produces
  deterministic canonical wire; immutable integrity-only receipt; caller sink
  remains open.
- Generated wire is accepted by the actual shipped receiver subprocess invoked
  with `python -B -m infra.backup.verify_bundle`, with exact receipt agreement.
- Missing/extra/duplicate or malformed stream sets and manifests refuse without
  sink writes; invalid declarations are rejected before temporary-file creation;
  missing sets are rejected before supplied iterators are consumed.
- Wrong, short, excessive, mutable or over-chunked contents and caller iterator
  exceptions (including forged public exceptions) have fixed safe diagnostics.
- Instrumented real temporary staging for a 131079-byte member proves bounded
  writes, bounded aggregate and readback request, and close before sink emission.
- Injected creation/write/flush/seek/read/truncation/corruption/close failures all
  refuse without sink writes and close their actual temporary fixtures.
- Declared per-member/aggregate overflow and actual per-member overflow refuse
  before excessive staging writes. Tests use small synthetic bytes and invalid
  oversized declarations; no full 64 MiB staging stress test is claimed.
- Partial sink writes complete; zero-progress, sink write/flush failure and forged
  sink exceptions normalize safely, retaining caller ownership. Failure tests show
  the documented possibility of partial external output.

## Settlement and limits

All contents were newly supplied synthetic bytes. Tests created only private
synthetic temporary files and a bounded receiver subprocess, which completed and
was reaped. No live acquisition, backup/data/credential reads, DB, service,
network, restore, install, Git, hosting or unassigned edit occurred. Linux, CI and
independent review are not claimed. Source, tests and this proof are frozen for
Main review/integration and any subsequent release.
