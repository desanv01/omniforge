# Supplied legacy case archive byte agreement

Assignment OF-P12-LEGACY-CASE-ARCHIVE-MATCH-A; Worker B; 1 December 2026.
Disposition: synthetic implementation frozen for Main review, with no actual
archive acquisition, persistence, migration conversion or cutover.

## Exact source

Only these three new sibling files belong to this delivery:

- `packages/contracts/migration/legacy_case_archive.py`: 4495 bytes, SHA-256
  `1998f2cecf415bf8567f08c328004029e1e5b4c7c88041634897ae147684db07`.
- `tests/contracts/migration/test_legacy_case_archive.py`: 9921 bytes, SHA-256
  `ecbe5729fcea5b17ff58f8d42dc4e6669a96ee2e7713e809dbec5ac4ec23b81b`.
- This proof; its final hash is reported separately to avoid self-reference.

Existing legacy case projection, migration reference/record validators and
reconciliation remain read-only dependencies. Normal package imports are used.
No shared source, dependencies or canonical coordination files changed.

## Contract

`observe_legacy_case_archive(original_bytes, *, source_system, source_id,
created_at, archived_bytes, mapping_version, candidate_case_id, archive_record)`
operates entirely on supplied objects. It returns a frozen, slotted
`LegacyCaseArchiveObservation` containing source identity, mapping version,
candidate UUID, normalized declared archive record, exact archive length and hash.
No original bytes, projection object, title, objective or supplemental content is
retained in the observation. `metadata()` returns fresh JSON-compatible metadata.

The source projection is rebuilt with `project_legacy_case`, rather than accepting
a caller-assembled projection. Thus existing export bounds (1–262144 immutable
bytes), UTF-8/JSON shape limits, canonical positive source ID, matching export ID,
creation timestamp agreement, title/question rules, source instance identity and
deterministic candidate identity apply directly. The caller's source timestamp
lexeme can differ from the export's when the existing timestamp rule accepts the
same instant. No alternate mapping logic is introduced.

Separately supplied archive bytes must be exact `bytes`, within the same nonempty
256 KiB bound, and byte-for-byte equal to the projected original export. Semantic
JSON equivalence is insufficient: different formatting, appended whitespace,
changed contents, truncation and mutable byte containers are refused. Returned
digest is SHA-256 of those exact original bytes and returned length is measured
from the observed immutable bytes, not caller-declared metadata.

The supplied mapping version must exactly match the shipped projection version.
The supplied candidate must be an exact, nonzero UUID object matching the rebuilt
candidate. The archive record must satisfy the existing migration record rules,
have disposition `archived`, have the rebuilt source identity and original digest,
and reference the `omniforge` / `artifacts` namespace. A case target, foreign
installation source, foreign mapping, converted/unsupported disposition or wrong
digest cannot be substituted. The current shared `_validate_record` and
`_target_uuid` helpers are reused directly; they validate primitive UUID integer
bits and return fresh UUIDs, discarding caller auxiliary metadata. The returned
record is freshly assembled from admitted immutable identity fields.

The record is a **declared reference** to an artifact UUID, not proof that the
artifact exists or that its bytes have been durably published. Arbitrary valid
nonzero artifact UUIDs cannot be authenticated by this pure operation. A coherent
alternative supplied source instance with its own matching projection and record
can be observed; the function does not authenticate source ownership or origin.

Observation metadata labels the outcome `supplied_archive_bytes_matched` and
keeps `durable_publication`, `grants`, `provenance_authenticity`, `converted_state`
and `cutover` explicitly `unverified`, with `complete: false`. The archive record
is suitable for later reconciliation under the same mapping and scope; successful
reconciliation still cannot establish these unverified properties. No converted
case record is produced. The original projection's unmapped/unassessed state is
not silently promoted to accepted migration state.

Fixed `LegacyCaseArchiveError` codes/messages are `invalid_source`,
`invalid_archive` and `invalid_association`. Input bytes, identities, metadata and
exception messages are never interpolated into diagnostics. Error paths suppress
exception context. The observation does not include raw caller error objects.

## Actual focused verification

Installed Python 3.11.15, MSC v.1944 64 bit AMD64,
`Windows-10-10.0.26300-SP0`, Pydantic 2.14.1. No installation occurred.

Command, from `omniforge-rebuild`:

```text
C:/Users/Dv/Desktop/OmniForge/analysis/coordination/scheduler-runtime/venv/Scripts/python.exe -B -X faulthandler -m unittest discover -s tests/contracts/migration -p test_legacy_case_archive.py -f -v
```

Initial execution receipt `572b99`: exit 1, stopped after the first test's empty
archive refusal. The fixed error was raised without explicit exception-context
suppression, while the focused diagnostic assertion required suppression for all
refusal paths. One bounded correction added `from None` to that direct refusal.
No test expectation was weakened. The same focused suite then ran as receipt
`2f5e44`: **exit 0, 7 tests passed in 0.016s**, no skips. No other suite was run.

Coverage:

- Exact agreement, deterministic immutable output, fresh nested metadata, no
  private title/body/state bytes in metadata, and no supplied path opens during a
  valid invocation (`builtins.open` patched to refuse acquisition).
- Later reconciliation accepts the returned archived record, counts one archived
  record and zero converted records.
- Different, reformatted, appended, empty, oversized and mutable archive bytes
  refuse; a reformatted source can be observed only with its own matching bytes
  and digest while preserving deterministic candidate identity.
- Invalid source export, source identity and creation-time disagreement refuse
  with fixed messages and suppressed context.
- Foreign/malformed mapping, candidate, source, target namespace, disposition,
  digest and reason associations refuse.
- Malformed exact UUID objects with absent, boolean, string, negative, zero and
  overflow integer bits refuse for both candidate and artifact. Valid UUID bits
  with mutable malformed auxiliary metadata normalize into fresh UUID objects.
- Same bytes from another source installation require that installation's own
  candidate and matching source record; cross-associated references refuse.

## Limits and settlement

All fixtures are newly supplied synthetic JSON bytes and references. No actual
legacy or archived data was read; no path acquisition, SQL, DB, service, credential,
network, tool installation, Git, provider or hosted operation occurred. There are
no runtime resources to settle. Linux/CI and independent review are not claimed.
Main owns review, integration and subsequent releases. Source and tests are frozen
after the single bounded correction; this proof records both observed executions.
