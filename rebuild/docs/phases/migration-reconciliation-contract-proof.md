# Supplied migration reconciliation contract v1

1 December 2026. OF-P12-RECONCILIATION-A provides `reconcile_ledgers(expected, observed)` for bounded synthetic, already-projected migration receipts. It returns an immutable deterministic `ReconciliationDelta` with missing, unexpected and changed entries, matched count, both disposition counts and both ledger digests. This advances the standalone validation boundary for OF-P12.04–05. Legacy acquisition, conversion and durable migration remain integration dependencies.

## Input semantics

Each frozen `MigrationLedger` carries schema version1, a scope identifier, a mapping version and a tuple of frozen `MigrationRecord` values. The two ledgers must have exactly equal scope and mapping version. A differing schema, scope or mapping version raises a fixed error before any delta is returned. Inputs are supplied Python records using exact documented types. Generic iterators, mutable record lists, dictionaries and coerced boolean versions refuse.

Stable source identity is the case-sensitive tuple `(source_system, source_entity, source_id)`. `SourceIdentity.from_provenance()` projects these three existing portable `Provenance` fields into an immutable identity. Changing the caller's provenance model afterward preserves the projected identity. Revision, commit and migration-version fields are outside this stable key. The caller supplies a separate ledger mapping version and the projection digest that represents its chosen mapping. The contract neither derives mappings nor verifies caller provenance claims.

Scope, mapping version, system/entity labels and reason codes admit1–100 ASCII characters. Source IDs admit1–200. All use an ASCII letter/digit first, followed by letters, digits, dots, underscores, colons or hyphens. The contract preserves exact spelling, with no case or alias normalization. Unicode, surrogate code points, spaces, path separators and controls refuse. A future acquisition adapter must define an explicit stable projection for legacy IDs outside this v1 policy and actual aliases.

Each record has exactly one selected disposition:

| Disposition | Required fields |
|---|---|
| `converted` | `TargetReference` with bounded target system/entity and a nonnil UUID, plus lower-case64-hex `payload_sha256`. `reason_code` is null |
| `archived` | The same target/reference and digest requirements, identifying the supplied archived projection |
| `unsupported` | Required bounded `reason_code`. Target and digest are null |
| `conflict` | Required bounded `reason_code`. Target and digest are null |

UUID and digest validation checks their representation. Target existence, authority, retention and the digest's relationship to actual bytes are asserted by the input producer. `payload_sha256` denotes the producer's mapping-version-projected payload digest. Raw legacy payloads, credentials and arbitrary metadata have no input field here. Additional candidate targets for conflicts require a future separately reviewed format.

Duplicate source tuples refuse within either ledger, including equal duplicate rows. Different systems or entities may reuse a source ID. Limits are1024 records and1MiB canonical metadata per ledger. Record count, field types and individual lengths are checked before serialization. The metadata byte cap adds a final check within those fixed field bounds. Upstream allocations and arbitrary acquisition work remain the caller's responsibility.

## Comparison and identity

Sort each admitted ledger by the three-part source key. Missing entries retain the complete expected record, and unexpected entries retain the complete observed record. A shared source key becomes changed when disposition, target reference, payload digest or reason differs. Each changed pair retains both complete records. Matched count includes only identical records. This means equal counts cannot conceal replaced source IDs or altered payload/target values.

Both sides have separate frozen `DispositionCounts(converted, archived, unsupported, conflict)` values. The expected total is `matched_count + len(changed) + len(missing)`. The observed total uses `unexpected` in place of `missing`. Identical unsupported/conflict rows can match, with `has_exceptions=True`. A consumer must retain that flag and the disposition counts when interpreting `matches=True`. The result describes agreement of supplied projections. The broader migration gate additionally requires source completeness, actual target integrity, resolved discrepancies and accepted recovery.

Each SHA256 binds this canonical record, using sorted JSON keys, compact separators, ASCII escaping, finite JSON values, UTF-8 and no trailing newline:

- Domain `omniforge-migration-projection-v1`
- `schema_version`, `scope` and `mapping_version`
- Sorted `records`, containing closed source, disposition, target, digest and reason fields with explicit nulls

Target UUIDs serialize as canonical lowercase strings. All metadata is ASCII under the admission policy. Reordering supplied records leaves their digests and the complete delta equal. Scope/version changes cannot compare as equivalent. No timestamp, mutable object identity, random ID or input order enters the digest.

The admitted record graph uses frozen dataclasses, immutable tuples, strict scalar fields and UUID values. `metadata()` returns fresh nested JSON-compatible dictionaries/lists. Editing this projection preserves the retained result. Fixed error codes/messages cover malformed ledger/version, limits, invalid identities/records, duplicate sources and incompatible context. Errors exclude supplied identity strings, digests and caller exception text. Any refusal produces no partial delta.

## Executed focused evidence

The already available pinned CPython3.11.15 environment ran the normal package import from the rebuild root. The exact new-module arguments were:

```text
python -B -X faulthandler -m unittest discover -s tests/contracts/migration -p test_reconcile.py -f -v
```

**11 tests passed in0.066s, exit0.** Each method reported `ok`. This focused invocation ran once, with no failing or repeated test attempt.

Fixtures cover all four dispositions, an identical expected/observed ledger and empty ledgers, hand-counted missing/unexpected/changed totals, equal counts with different payloads/targets/reasons or source IDs, duplicate source refusal on either side, incompatible scope/mapping/schema, target/digest/disposition validation, existing provenance projection, strict portable identities, exact1024-record admission and excess refusal, deterministic ordering, frozen nested records and fresh metadata. A successful comparison also ran while selected filesystem, process and network entrypoints were trapped. These are in-memory synthetic checks for the supplied receipt boundary.

Ready for independent review and Main's applicable Git/CI delivery. Actual legacy reads, mapping/conversion, source-set completeness, target acquisition, SQL, row multiplicity extraction, credential migration, filesystem artifacts, durable idempotent import, restore/cutover and Phase12 acceptance require separate execution evidence.

## UUID correction and changed-suite evidence

Independent review identified that an exact `UUID` object can be caller-constructed with invalid primitive bits or unusual auxiliary metadata. The earlier type/nonnil check could admit such an object until serialization. Main preserved the original three-file freeze and11-test receipt.

Required target IDs now admit only exact UUID objects whose `int` is an exact Python integer in `1..2**128-1`. Missing bits, booleans, other primitive types, zero, negative and excess values produce the fixed `invalid_identity` error. The boundary constructs a fresh standard UUID from accepted bits and retains that canonical value in a fresh target record before hashing, equality comparison or serialization. Caller auxiliary metadata is excluded from the admitted record graph.

One focused regression covers malformed exact UUIDs on both ledger sides, missing bits and a valid UUID carrying mutable unusual metadata. It checks canonical equality/digests, fresh standard metadata and retained result identity after subsequent forced caller-object mutation. The changed focused module ran once using the same pinned interpreter and command above. **12 tests passed in0.064s, exit0**, including the new regression. Every method reported `ok`. The earlier11-test result remains the original checkpoint.
