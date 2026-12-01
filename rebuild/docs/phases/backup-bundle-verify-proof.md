# Backup bundle integrity command proof

Assignment: OF-P11-BACKUP-VERIFY-CLI-A. Worker B, 1 December 2026.
Disposition: focused synthetic implementation frozen for Main review. This is an
integrity-only stdin receiver; no real backup or restore was performed.

## Frozen implementation

Exactly three new sibling files belong to this delivery:

- `infra/backup/verify_bundle.py` (6076 bytes), SHA-256
  `52ee94e5d59c157d662b07a63065e35e1d85e93e0d12eeeca654072fe5610b6d`.
- `tests/contracts/backup/test_verify_bundle.py` (10531 bytes), SHA-256
  `f457b34f663da4f78622a53deb854fea793fe60c7db1652fe41d61c8a7cc4f53`.
- This proof. Its exact final hash is reported separately to avoid self-reference.

The existing `packages.contracts.backup.manifest` builder and stream verifier are
read-only dependencies. Normal package imports are used, with a code-directory
bootstrap for direct script execution. No common dependencies or other files changed.

## Version 1 wire contract

Run `python -B infra/backup/verify_bundle.py` from the sibling root, without
arguments. Supply binary stdin; send stdout and stderr to caller-owned sinks.

The first frame is one strict UTF-8 JSON line terminated by LF, including at most
66560 bytes with that LF. CR bytes, a missing LF, duplicate object keys, floats,
nonfinite numbers, integer tokens exceeding eight characters, nesting above eight
levels, unknown keys and malformed UTF-8 are refused. JSON object key order and
insignificant whitespace are not identity requirements.

The closed header is:

```json
{"schema_version":1,"kind":"backup_integrity_bundle","manifest":{}}
```

Here the placeholder manifest must be the complete output of the shipped
`BackupManifest.metadata()`, including its declared `manifest_sha256`, domain,
schema version, backup/snapshot identities, complete provenance, members, and the
three `unverified` claims. The receiver validates closed provenance and member
shapes, builds a fresh admitted manifest, then compares canonical JSON bytes of
the complete supplied metadata with the builder's metadata. This comparison
requires exact primitive representations, the computed digest and canonical
member order (ascending member ID). It also prevents boolean/integer aliases,
unknown fields or upgraded consistency/credential/restore assertions.

Immediately after LF, concatenate each member's raw bytes in exactly that member
order, without separators, per-member headers or base64. Each declared length
defines one frame. Empty members consume no bytes. Hashes identify contents,
including binary NUL, non-UTF-8 bytes, CR/LF and byte 0x1a. A one-byte read must
establish exact EOF after all member frames. Concatenated bundles and trailing
whitespace are therefore refused along with every other trailing byte.

The existing contract enforces 1–64 members, exactly one database dump, portable
identities without case aliases, unique role/source pairs, at most 25 MiB per
member, 64 MiB total, and a canonical declaration of at most 64 KiB. Payload reads
request at most 64 KiB, stop at each declared boundary and support short reads.
The existing verifier additionally limits yielded chunks to 4096 per member;
extremely fragmented custom streams can be refused under that existing limit.
The command retains the header and bounded chunks, not the whole payload. An
invalid header is refused before reading payload bytes.

Success emits one compact JSON receipt, bounded to 1024 bytes, only after every
stream's size/hash and exact EOF pass. It contains schema version, manifest hash,
verified member/byte counts, `byte_integrity: matched`, and explicitly
`snapshot_consistency`, `credentials`, `restore`: `unverified`. No supplied IDs,
provenance, paths or member contents appear in the receipt.

Exit 0 means that receipt was written and flushed. Input/integrity refusal is exit
2 and fixed stderr `backup_bundle_verify_invalid_input` plus LF. I/O failure is
exit 74 and fixed stderr `backup_bundle_verify_io_failure` plus LF when writable.
An unwritable diagnostic sink also returns 74. Diagnostics never interpolate
caller data or exception messages. Descriptor writes on both executable output
channels avoid buffered shutdown/reflush replacing exit 74. Partial writes are
completed; a write failure may leave a partial external receipt, so callers must
require exit 0 and a complete receipt. This command has no filesystem commit.

## Actual focused execution

Installed interpreter: Python 3.11.15, MSC v.1944 64 bit AMD64; platform
`Windows-10-10.0.26300-SP0`; installed Pydantic 2.14.1. No installation occurred.

Executed once from `omniforge-rebuild`:

```text
C:/Users/Dv/Desktop/OmniForge/analysis/coordination/scheduler-runtime/venv/Scripts/python.exe -B -X faulthandler -m unittest discover -s tests/contracts/backup -p test_verify_bundle.py -f -v
```

Observed execution receipt `f3fdec`: exit 0, **8 tests passed in 6.662s**, no skips.

Coverage includes actual subprocess binary success and receipt parsing;
incomplete and trailing input; argument refusal without reflecting the argument;
real closed-stdout and closed-stderr subprocesses, both settling at 74; fixed
diagnostics and no premature receipt; incomplete, changed and reordered payload;
closed manifest/provenance/member shapes and digest/order/type/count/size/identity
refusals; duplicate JSON keys, encoding, numeric, depth and line bounds; malformed
metadata before payload consumption; bounded 64 KiB chunk boundaries with a
131077-byte synthetic member; short reads and empty members; read failures,
partial writes and diagnostic write failure. A valid in-process invocation also
patches `builtins.open` to refuse supplied-path acquisition.

These are Windows results. Linux execution, CI, independent review and integration
are Main's subsequent gates. The shipped manifest suite was not rerun.

## Limits and settlement

All data were supplied synthetic bytes or in-memory declarations. No supplied
path is opened, no extraction/discovery/persistence occurs, and stdin remains
caller-owned. Python's normal code imports remain necessary. No live backup,
legacy or credential reads, restore, DB/service activity, network, installs, Git,
hosted work or shared edits occurred. Matching an untrusted declaration establishes
only byte integrity against that declaration, not authenticity, origin, consistent
snapshot capture, credential exclusion, database validity or restorability.
The receiver waits for the caller's EOF; no wall-clock deadline is imposed on
stdin. Synthetic subprocess fixtures have bounded timeouts and close/reap their
own children. Source is frozen pending Main review and any subsequent instruction.
