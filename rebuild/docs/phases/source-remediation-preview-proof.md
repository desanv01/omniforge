# Supplied source remediation preview proof

OF-P07-SOURCE-REMEDIATION-PREVIEW-A; Worker B; 1 December 2026.
Disposition: pure synthetic implementation frozen for Main review. No application
of a patch or execution/effectiveness assessment occurred.

## Exact owned files

Only these three new sibling files belong to this delivery:

- `packages/contracts/source/remediation_preview.py`: 11827 bytes, SHA-256
  `4c35726e915bd69a0f54c1d0e7bf26e0cd776c986a6d5c18f28864405676b153`.
- `tests/contracts/source/test_remediation_preview.py`: 13833 bytes, SHA-256
  `8d42418280ca4e402d37225ca64ccefb0c3e8406f9a59fdea8adf944f8ef6bf8`.
- This proof; its final hash is reported separately to avoid self-reference.

The shipped snapshot limits, immutable types, identity builder, metadata and
provenance validation are read-only dependencies. Normal package imports are used.
No existing source, shared dependency or runtime changed.

## Callable contract

`preview_remediation(snapshot, *, expected_snapshot_sha256, edits)` accepts one
supplied immutable `SourceSnapshot`, its explicit expected snapshot SHA-256, and
an immutable tuple of 1–128 exact `ByteEdit` records. Every edit carries an exact
existing path, that member's original digest, integer `start` and `end` offsets,
and immutable replacement bytes. Offsets describe half-open `[start, end)` ranges
in the original member bytes. They are byte positions, not lines or characters.

Admission checks exact snapshot/provenance/capture/file/blob record types, tuple
and count bounds, and positively bounds every nested scalar before any builder
or serializer call. This includes exact primitive types and lengths for provenance,
all capture fields, integrity/enumeration, paths, digests, member flags/sizes and
snapshot counts/identities. Fresh UUIDs copy only validated primitive integer bits;
caller auxiliary metadata is discarded. A sanitized record contains only copied
bounded primitives, fresh UUIDs and bounded immutable content bytes. No supplied
record's `metadata()`, `to_model()` or raw `asdict` is called. The shipped builder
receives only sanitized inputs, then the sanitized record must equal the rebuilt
snapshot, including all metadata and unique blob references. Forged IDs, schema, file flags,
capture, provenance, content, ordering or unreferenced/duplicate blobs therefore
do not become an edit context. The expected snapshot digest must be exact lowercase
SHA-256 and match this admitted snapshot. Each edit's original member digest must
match the admitted path before its range is used.

Ranges must be concrete integers (booleans and floats refuse), with
`0 <= start <= end <= original length`. Empty ranges are insertions. Nonempty
ranges may be adjacent but may not overlap. An insertion may not share another
edit's start/end boundary or lie inside another range; duplicate insertions and
duplicate ranges refuse. This explicit boundary policy avoids order-dependent
interpretations. Edits on each path sort by original start/end before projection,
so caller tuple order does not alter candidate bytes. Empty replacement bytes
permit deletion within a member; a whole-member byte deletion retains its path
as an empty file. No-op replacements are permitted and produce no changed-member
entry. Missing/empty edit sets refuse.

All replacement and projected sizes are checked before candidate construction.
The original snapshot remains unchanged, including its bytes and identities.
The frozen result retains a rebuilt equivalent original snapshot, the immutable
candidate, edit count and immutable changed-member tuple. Candidate file paths,
regular-file kinds and executable flags are preserved exactly. Content digests,
sizes, snapshot/entry/artifact identities and deduplication are recomputed using
the existing snapshot builder. The original-offset edits never shift the meaning
of a later edit's original range.

## Candidate provenance and metadata

The candidate inherits only source identity and the declared mapping/source schema
context. Its source commit and revision are cleared, capture time is unknown, and
enumeration is `supplied_set` even if the original asserted a complete tree. A
synthetic projection must not claim to be bytes captured from the original commit,
revision, timestamp or a newly observed complete filesystem tree.

Fresh metadata labels origin `in_memory_supplied_edits`, binds the parent snapshot
digest, and explicitly explains inherited identity/mapping/schema, cleared
revision/commit and unknown capture. It includes compact before/after snapshot
UUID/hash/tree hash/count/size identities and changed member paths, sizes and
digests. It contains neither original/replacement bodies nor raw edit records.
Application and execution are `not_performed`; remediation effectiveness and tree
completeness remain `unverified`. A byte projection is not evidence of a fixed
vulnerability or a safe/working program. Declared provenance authenticity is not
established. Callers must keep the preview metadata with the candidate when
explaining its derivation; the candidate is not independently published provenance.

## Bounds and fixed refusals

Existing limits apply: at most 64 members, 1 MiB each, 8 MiB aggregate supplied
member bytes, 64 KiB snapshot metadata, and portable source paths of at most 240
characters. Each replacement is at most 1 MiB and total supplied replacements are
at most 8 MiB. Up to 128 edits are allowed; these are not instructions to discover
additional paths. Output candidate file/aggregate size is calculated before
materializing its bytes, and the shipped builder checks metadata and identity.
Preview summary metadata is additionally checked against a 64 KiB bound before a
result is returned. Original/candidate snapshots and replacement inputs are
bounded in-memory objects, not a claim of an 8 MiB total process RSS limit.

`RemediationPreviewError` uses fixed messages for `invalid_snapshot`,
`stale_snapshot`, `invalid_edits`, `stale_member`, `invalid_range`,
`ambiguous_ranges`, and `size_limit`. No supplied path/body/exception text is
interpolated into these messages, and exception context is suppressed. No partial
candidate result is returned after a refusal. There is no sink or persistence step.

## Actual focused evidence

Installed Python 3.11.15 MSC v.1944 64 bit AMD64,
`Windows-10-10.0.26300-SP0`, Pydantic 2.14.1. No installation occurred.

Focused command from the project root, using the existing installed interpreter:

```text
python -B -X faulthandler -m unittest discover -s tests/contracts/source -p test_remediation_preview.py -f -v
```

Original implementation: **exit 0, 8 tests passed in 0.085s**. Review then identified
an admission issue: forged nested metadata could reach serialization/deepcopy
before positive scalar bounds. The revised admission copies only exact bounded
primitives, reconstructs UUIDs and compares a sanitized record with the rebuilt
snapshot. One changed focused execution: **exit 0, 9 tests passed in 0.088s**,
no skips, failure or repeated changed run. No other suite ran for this correction.

Coverage includes exact text/binary/empty member edits; preserving original bytes
and metadata, paths and flags; immutable results and fresh body-free summaries;
candidate provenance clearing and parent context; deterministic reordered edits;
original offsets with adjacent replacements, insertions, deletions and no-ops;
stale snapshot/member claims; missing, duplicate, overlapping and insertion-boundary
ambiguities; strict range/replacement types; forged snapshot content, metadata,
ordering and malformed UUID bits; replacement and projected member/aggregate caps;
exact summary-size admission and one-byte-lower refusal; all 128 allowed edits;
and downgrade of asserted completeness to a supplied candidate set. An aggregate
fixture uses eight supplied 1 MiB members with deduplicated identical content to
exercise the real 8 MiB member-total boundary and refuse one extra candidate byte.
No filesystem resources are needed; a valid invocation blocks file opens, sockets
and subprocess creation during the preview to guard against acquisition/execution.

The added regression supplies oversized capture, integrity, provenance and digest
strings, forged capture provenance, and custom non-scalar objects in every metadata
category. It asserts fixed refusal before canonical serialization, source `asdict`
or supplied snapshot metadata calls. Custom deepcopy/string/equality/length hooks
remain untouched. A UUID carrying a custom auxiliary object normalizes without
copying or invoking it. These tests demonstrate admission behavior rather than
asserting a memory measurement for arbitrary hostile input objects.

## Limits

All bytes were newly supplied synthetic fixtures. No actual source/legacy
acquisition, patch application, scanner, contained code execution, target or
vulnerability reproduction, DB/runtime, credentials, network, install, Git, hosting
or shared mutation occurred. There are no temporary resources or child processes
to settle. Windows evidence only; CI/Linux/independent review are not claimed.
The three assigned paths are frozen pending independent review and integration.
