# Registered supplied-source range resolution

This pure contract resolves one exact byte reference already registered in a
supplied-source coverage ledger. It returns metadata only, without an excerpt,
analysis, execution, acquisition or authority claim.

## Exact files

- `packages/contracts/source/coverage_location.py`: 5266 bytes; SHA-256
  `2f95974d4ec149dfda9890519b779cb24413d6a36287757dc1d4cd6273adffcb`.
- `tests/contracts/source/test_coverage_location.py`: 12725 bytes; SHA-256
  `00e6a367ae80e6b08a7e48292ce673d5c0397bb5f6514dced1ca5e2ef1e7cd94`.
- `docs/phases/source-coverage-location-proof.md`: this proof; its final hash is
  reported separately to avoid self-reference.

Only these three new files belong to this change. Accepted snapshot and coverage
contracts remain unchanged read-only dependencies.

## Public contract

`resolve_covered_range(snapshot_input, *, expected_snapshot_sha256,
expected_coverage_sha256, method, rows, locator)` accepts the original supplied
`SourceTreeRequest`, independently supplied expected snapshot and ledger hashes,
the original method/rows, and one closed frozen `RangeLocator`.

The locator contains only the selected path, member SHA-256, original member byte
length, and half-open start/end offsets. Exact primitive types and bounds are
checked before use. No mapping, extra payload, custom scalar object, source body,
artifact URI or filename acquisition instruction is accepted as a locator. Both
expected hashes must be exact lowercase SHA-256 strings; the resolver cannot
establish how independently a caller obtained those expected values.

The shipped public `build_source_snapshot` reconstructs and verifies the immutable
snapshot from original supplied inputs. Its digest must match the expected
snapshot. The shipped public `build_coverage` then reconstructs and validates the
coverage ledger from that snapshot and the supplied original method and rows.
Its digest must match the independent expected coverage digest. No caller-built
ledger output object or preassembled receipt is accepted as proof of admission.
Snapshot/member identities, source context, method version and all declared rows
and references therefore remain covered by the existing public builder rules.

Resolution requires a matching `processed` row for the exact case-sensitive path,
member digest and original length. That row must contain a reference with exactly
the same snapshot/path/member identity, length, start and end. Merely being inside
a registered range is insufficient. Unregistered sub-ranges, super-ranges, partial
overlaps, other members, unreported/skipped paths and processed rows without the
reference refuse. Missing or forged source bytes cannot bypass reconstruction.
Input member/row/reference ordering normalizes through the public builders and
does not alter the resulting receipt.

The resolver hashes a bounded memory view of the exact original byte interval.
Byte ranges need not correspond to text characters or decoded strings. It returns
a frozen `CoveredRangeReceipt` binding range SHA-256 and byte count to snapshot,
ledger, selected member hash/length and exact range. Fresh metadata contains only
that selected portable path, never unrelated ledger paths or source excerpts.
It labels the observation `registered_supplied_bytes_matched`, execution
`not_performed`, authority `not_attested`, and findings, analysis completeness,
repository completeness and provenance authenticity `unverified`.

A matching registered reference proves byte agreement within the supplied
declarations. It does not prove that any scanner examined the bytes, that a finding
exists, that provenance is authentic or authorized, or that the repository was
captured completely. No durable record, publication, grants or storage authority
is created.

## Bounds and refusal behavior

Existing snapshot caps apply: 64 members, 1 MiB per member, 8 MiB member total,
64 KiB snapshot metadata and portable paths up to 240 characters. Coverage keeps
its existing 64-row, 8-reference-per-row, 256-reference-total and 128 KiB metadata
bounds. The resolver selects one nonempty interval with strict integer offsets
`0 <= start < end <= original member length`; booleans/floats refuse. It hashes at
most one member's 1 MiB without returning the selected bytes. Canonical receipt
metadata must fit 2048 bytes before a result returns.

Fixed `CoverageLocationError` codes are `invalid_context`, `invalid_locator`,
`invalid_snapshot`, `stale_snapshot`, `invalid_coverage`, `stale_coverage`,
`unregistered_range`, and `metadata_limit`. Diagnostics interpolate no supplied
content, paths or raw exception messages. Dependency handlers record only a fixed
code and raise the public failure after leaving the original handler; context and
cause are empty. This excludes dependency source-bearing errors from the public
exception chain, without claiming to erase ordinary input frame locals. No partial
receipt returns on refusal.

## Focused synthetic evidence

Portable command using the installed Python 3.11 environment:

```text
python -B -X faulthandler -m unittest discover -s tests/contracts/source -p test_coverage_location.py -f -v
```

Actual Windows result: **exit 0; 8 tests passed in 0.056s; no skips, failures or
reruns**. No other module ran for this change.

Tests cover exact multibyte, binary and mixed ranges with independently computed
hashes; deterministic member/row/reference reordering; expected snapshot/ledger
and method/row identity changes; unregistered sub/super/overlapping ranges and
foreign member context; closed locator primitive/bound checks and custom hook
refusal; malformed/forged rows and references; inconsistent and consistently
changed supplied bytes; omitted/unreported or unreferenced processed rows;
immutable fresh metadata excluding source bodies and unrelated paths; exact
metadata cap and one-byte-lower refusal; and source-bearing dependency failures
with empty context/cause chains. A valid call blocks file opens, network sockets
and subprocess creation to guard against acquisition or execution.

Only newly supplied synthetic bytes were used. No scanner, exploit/reproduction,
code execution, acquisition, durable authority/storage, DB, network, installation,
Git or shared-source modification occurred. There are no runtime resources to
settle. Linux/CI and independent review are not claimed. The three files are
frozen pending independent review and integration.

## Locator admission correction

Review identified that an exact `RangeLocator` created without initialization
could expose missing slots as raw `AttributeError`. Admission now reads each of
the five slots once into detached local values under an `AttributeError` guard.
Missing-slot failure is raised as fixed `invalid_locator` after leaving that
handler. Only the detached primitives are validated and used to construct the
fresh admitted locator; other reviewed behavior remains unchanged.

One new regression covers a wholly uninitialized exact instance, every partially
initialized prefix and each independently missing slot. Each case proves both
public builders remain uncalled and the public failure has empty context/cause.
One changed focused module pass with the same portable command completed:
**exit 0; 9 tests passed in 0.056s; no skips, failures or reruns**. No other module
or operation was added for this correction.
