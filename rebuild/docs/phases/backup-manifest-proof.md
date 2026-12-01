# Supplied backup integrity manifest and stream verification

OF-P11-BACKUP-MANIFEST-A, 1 December 2026.

`build_manifest` pairs exactly one declared database dump and zero or more artifact members under explicit operator-supplied backup and snapshot identities. `verify_streams` checks explicitly supplied byte-chunk iterables against that immutable declaration. Both functions operate on supplied synthetic-compatible values without acquiring or persisting resources.

## Declaration and identity

`BackupMember` declares an opaque portable member ID, role, source ID, byte count and lowercase SHA-256. Supported roles are `database_dump` and `artifact`. Member IDs are ASCII identifiers of at most 100 characters, without path separators. They identify stream slots and are never interpreted as filesystem paths. Case-insensitive member aliases refuse. A role/source pair occurs once, and exactly one database dump is required. Artifact content deduplication is outside this contract; distinct declared sources may share the same content digest.

The input provenance uses the shipped evidence `Provenance` model and portable metadata checks. All provenance strings are independently bounded and checked for control and surrogate code points. The manifest copies them to immutable tuples so later caller mutation cannot change the declaration. Frozen members are sorted by member ID. The versioned canonical JSON declaration includes backup/snapshot identities, all provenance and every member field. Its SHA-256 changes when that declared scope or content changes and is deterministic across member input order. This digest identifies the declaration and provides no signature or independent origin authentication.

Bounds are 64 members, 25 MiB per member, 64 MiB aggregate declared bytes and 64 KiB canonical metadata. Counts and byte declarations require exact integers, with booleans rejected. The digest format matches the existing evidence artifact rule. The builder returns a version 1 frozen manifest. Verification readmits its complete declaration and compares the canonical object and hash, rejecting forged, inconsistent or unsupported manifest values.

## Streaming behavior and outcomes

The verifier accepts a tuple of `SuppliedStream(member_id, chunks)`. It validates the entire stream-member set and rejects missing, extra or duplicate streams before consuming any member. Stream order may differ from manifest order. It processes each member once, incrementally hashing immutable byte chunks without accumulating the full content. A receipt is returned only after all declared members match.

Chunks are bounded to 64 KiB and 4096 chunks per member, including empty chunks. Zero-length members support an empty iterable or bounded empty byte chunks and require the empty-content digest. Binary content is hashed exactly. An overlong stream refuses on its first excess chunk and is not drained. A short stream produces the fixed size error; an equal-size changed stream produces the fixed digest error. Iterator failures become a fixed read error with no raw exception or member content in the diagnostic. Caller-owned iterables are not closed or retried; their lifecycle and cancellation remain with the caller. Per-iteration bounds do not preempt a caller iterator that blocks inside its own code.

Errors have fixed code/message pairs, including `missing_member`, `extra_member`, `size_mismatch`, `digest_mismatch`, role and duplicate-source errors, and chunk/count/byte limits. A failed verification publishes no successful or partial receipt. Already consumed caller streams remain consumed, so a later caller retry requires independently supplied fresh streams.

The successful receipt explicitly reports `byte_integrity=matched`, `snapshot_consistency=unverified`, `credentials=unverified` and `restore=unverified`. A shared snapshot ID is an operator assertion. Matching member bytes cannot establish that database and artifact capture were transactionally consistent, that the dump is semantically valid, that credentials work or that a restore succeeds. Snapshot creation, durable storage, authentication, backup authority, consistency and restore execution need separate integration and proof.

## Executed focused synthetic suite

One invocation used the existing Python 3.11.15 environment from the sibling root, with bytecode writes disabled.

```text
python -B -m unittest discover -s tests/contracts/backup -p test_manifest.py -v
Ran 7 tests in 0.009s
OK
exit 0
```

The seven tests exercise database plus binary/empty artifact verification; deterministic ordering, scope separation, immutable provenance and detached metadata; missing/extra/duplicate streams before consumption; distinct short/long/digest/read failures and non-draining excess refusal; exactly-one-database, source duplicates and ID aliases; declaration limits, invalid digests, forged manifest hashes and strict schema versions; chunk types, sizes and progress caps. Supplied bytes and metadata are synthetic. The proof performs no real backup, persistence, acquisition, restore, service or credential operation.

## Iterator diagnostic correction

OF-P11-BACKUP-MANIFEST-STREAM-ERROR-FIX, 1 December 2026. The preserved initial implementation caught `BackupIntegrityError` around both caller iteration and local content checks. A caller iterator could therefore select a content diagnostic or expose a modified public exception message. The corrected implementation handles `iter(chunks)` and `next(iterator)` in dedicated exception boundaries. Every ordinary caller exception, including `BackupIntegrityError`, becomes the fixed `stream_error` with its original exception context suppressed. `StopIteration` from advancement remains normal EOF. Chunk type/count/size checks and local size/digest comparisons execute outside those caller boundaries.

The changed focused suite ran once under the same installed Python 3.11.15 environment and command shown above. All eight tests passed in 0.011 seconds, exit 0. The new regression covers both iterable creation and advancement, using ordinary exceptions and caller-raised public exceptions carrying a synthetic unsafe message. It checks the fixed code and message, suppression of the unsafe message in formatted exception output, and one attempt per failing iterator operation. Existing tests retained normal EOF, zero-length, chunk, size, digest and early excess refusal behavior. Main preserves the original three-file source and seven-test proof separately.
