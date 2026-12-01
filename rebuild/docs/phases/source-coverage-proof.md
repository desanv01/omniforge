# Supplied source coverage ledger

This pure contract records caller-declared passive analysis observations against
an immutable supplied source snapshot. It performs no analysis, acquisition or
execution. Implementation and focused synthetic evidence are frozen for review.

## Files

- `packages/contracts/source/coverage.py`: 11850 bytes; SHA-256
  `cdb6b949941443d3043b8b9f1b42340d3fb96750677fbb34cb9ea235ca8fb70a`.
- `tests/contracts/source/test_coverage.py`: 10526 bytes; SHA-256
  `6e75de3ec224881719d219bd532485a47948a972e4b7a2bba9a82ff69c9a05ad`.
- `docs/phases/source-coverage-proof.md`: this proof; its final hash is reported
  separately to avoid self-reference.

These are the only three new files. The shipped source snapshot implementation
and all dependencies remain unchanged.

## Admission and identity

`build_coverage(snapshot, *, expected_snapshot_sha256, method, rows)` accepts one
already supplied `SourceSnapshot`, an exact expected snapshot digest, a named
`PassiveMethod(method_id, version)` and an immutable tuple of `CoverageRow` values.
Method identity/version are 1–100 character portable ASCII identifiers; they name
a caller-declared passive method and never select or execute a command.

Snapshot admission positively bounds and copies every metadata scalar into exact
primitive values before serialization, converts valid primitive UUID integer bits
to fresh UUID objects and validates bounded immutable content. No supplied
snapshot `metadata()` or provenance `to_model()` method is called. The contract
constructs a fresh admitted `SourceTreeRequest` from sanitized provenance, capture
and member bytes, invokes the shipped public `build_source_snapshot`, and requires
the complete sanitized snapshot to equal that rebuilt snapshot. This preserves
all existing snapshot identity, metadata, path, count, content and capture rules
without importing a private validator from another feature.

The expected snapshot SHA-256 must match the admitted snapshot exactly. Each
supplied row independently carries the same snapshot digest, exact case-sensitive
member path, member content digest and original byte length. Unknown paths, stale
hashes, changed lengths, booleans posing as lengths, foreign snapshot associations
and malformed context refuse. Snapshot content identity alone does not prove
origin, current filesystem state or authenticity of supplied provenance.

## Status and coverage meaning

The closed vocabulary is:

| Status | Allowed fixed reasons |
| --- | --- |
| `processed` | `declared_processed` |
| `skipped` | `caller_excluded`, `method_limit` |
| `unsupported` | `unsupported_member` |
| `failed` | `analysis_failed` |
| `unreported` | `no_observation` |

One observation per supplied path is allowed. Repeated paths refuse even when
identical, so contradictory status observations cannot be hidden by ordering.
Every admitted snapshot member appears once in the resulting sorted ledger.
Omitted paths become `unreported`; an explicit unreported row and an omitted row
normalize identically. Input order does not affect the result.

Counts distinguish all five states and retain failure/unsupported outcomes.
Metadata reports supplied member count/bytes, declared processed member bytes,
whether every supplied path has a report and whether every nonempty supplied set
is declared processed. Empty sets have zero counts and do not claim all paths were
processed. Byte totals count each supplied member even when contents deduplicate;
they do not measure actual bytes examined by any method or evidence-range union.

Processed means only the caller's declaration. Even all supplied paths declared
processed leaves analysis completeness, findings and repository completeness
explicitly `unverified`; method execution is `not_attested`. Supplied sets cannot
establish that the original repository was fully captured or fully analyzed.

## Optional byte references

Processed rows alone may carry optional `ByteReference` values. Each repeats the
exact snapshot/path/member digest/original length and identifies an integer,
nonempty half-open interval with `0 <= start < end <= member length`. A reference
cannot point at a different path or snapshot. Boolean/float offsets, empty,
negative and out-of-bounds ranges refuse. Empty members therefore cannot carry a
nonempty reference. No body, snippet, artifact locator or arbitrary message field
is accepted. Such an interval is a metadata reference, not a finding or attestation
that its bytes were inspected.

Duplicate intervals refuse. Distinct overlapping intervals are permitted because
references are identifiers rather than coverage counters. References sort by
start/end, independent of caller order. References on skipped, unsupported,
failed or unreported rows refuse to avoid contradictory coverage claims.

## Immutability, determinism and bounds

The frozen, slotted `SourceCoverage` retains only snapshot/tree hashes, normalized
method identity, immutable normalized rows/references and a deterministic
domain-separated SHA-256 of the metadata excluding its own digest. It retains no
source snapshot, content bytes or raw input/error objects. `metadata()` returns a
fresh JSON-compatible projection with no source text or executable instructions.

Existing snapshot caps apply: 64 members, 1 MiB each, 8 MiB member total, 64 KiB
snapshot metadata and portable paths up to 240 characters. Coverage accepts at
most 64 supplied rows, 8 references per row and 256 references overall. Complete
canonical result metadata must fit 128 KiB before a result can return; even
otherwise valid combinations of maximum-length paths and references can hit this
independent report cap. Counts, strings and reference bounds are checked before
serializing the report, so serialization operates only on bounded primitives.

Fixed `SourceCoverageError` codes are `invalid_snapshot`, `stale_snapshot`,
`invalid_method`, `invalid_rows`, `invalid_context`, `invalid_status`,
`invalid_reference`, and `metadata_limit`. Fixed messages interpolate no supplied
text or exception messages and suppress exception context. Refusal returns no
partial ledger. There is no sink, file write, scanner invocation or persistence.

## Focused synthetic evidence

Executed once using the installed Python 3.11.15, Pydantic 2.14.1, on Windows:

```text
python -B -X faulthandler -m unittest discover -s tests/contracts/source -p test_coverage.py -f -v
```

Actual result: **exit 0; 8 tests passed in 0.106s; no skips, failures or reruns**.
No other test module was run for this change.

Tests cover all five states, missing and explicit unreported rows, deterministic
row/reference ordering and method/reference identity changes; exact snapshot,
path, digest and length binding; fixed status/reason vocabulary; duplicate and
contradictory observations; evidence interval bounds and foreign,
malformed or duplicate references; empty and fully declared processed sets;
immutable results, fresh nested metadata and absence of source bodies; 64 rows,
256 references, aggregate reference overflow and exact metadata-size boundary;
and forged snapshot identity/content/metadata with malformed UUID bits. Poisoned
and oversized nested metadata refuse before serialization/deepcopy hooks. A valid
in-process call blocks file opens, sockets and subprocess creation to guard
against accidental acquisition or execution.

Only synthetic caller-supplied bytes and metadata were used. No real source,
artifact or filesystem acquisition, target interaction, scanner, command/policy
execution, DB, network, installation, Git or shared-file modification occurred.
No temporary files or processes require settlement. Linux, CI and independent
review are not claimed; review and integration remain separate.
