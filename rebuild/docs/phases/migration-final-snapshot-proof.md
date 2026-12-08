# P12.07 final snapshot and append-only delta contract

`packages.contracts.migration.final_snapshot` reconciles a bounded supplied
inventory with caller-vetted mapping and archival receipts. The caller
independently retains the source revision and manifest SHA-256 for each
inventory. The contract consumes nonsecret IDs, sizes, digests, dispositions,
and target references.

## Snapshot and delta

1. Build the base and final snapshots with `build_snapshot(identity, entries)`.
   Each identity includes the source system, inventory scope, inventory ID,
   opaque source revision, and mapping version. Each entry carries the shipped
   three-part source identity, its immutable row or object revision, the
   original byte count, and the original SHA-256. Sorting by the stable source
   tuple gives deterministic output. The inventory hash commits to those
   entries and counts. The manifest hash additionally commits to the exact
   snapshot identity.
2. Freeze the declared additions with
   `build_delta(base_manifest_sha256=..., final_manifest_sha256=..., additions=...)`.
   The delta SHA-256 commits to both endpoint hashes, the sorted additions,
   and their exact count and byte total.
3. Pass the two independently retained endpoint SHA-256 values to
   `validate_append_only`. It rebuilds the seals, requires the same source
   system, scope and mapping version, and requires a new inventory ID and
   source revision. Existing records must survive with identical revision,
   size and digest. Observed additions must match the explicit append set.
   A new revision with an identical inventory can declare an empty delta.
   Source revision strings are opaque. The authorized controller establishes
   revision ordering and inventory completeness.

## Reconciliation

`reconcile_snapshot` accepts the independently retained final manifest digest,
expected and observed `MappingReceipt` wrappers around shipped
`MigrationLedger` values, and an `ArchiveReceipts` collection. Every wrapper
is bound to the same exact manifest SHA-256. Both mapping ledgers use its scope
and mapping version. The report includes the existing ledger digests and
disposition counts and a canonical archive receipt digest.

Every selected source requires a matching mapping record. For each expected
`archived` record, the supplied archive receipt must match the vetted target
reference and the inventory's original SHA-256 and byte count. Converted
records compare the projected payload digest and target through the shipped
ledger reconciliation. `ArchiveReceipt.from_legacy_case` projects the
existing vetted legacy-case archive observation into artifact reference and
size metadata. The caller retains the full case/publication evidence.

Findings use stable source identities and distinguish missing entries, unknown
entries, and conflicting values. Matching unsupported or conflict dispositions
remain findings, so the final reconciliation refuses agreement on unresolved
items. Malformed, unpinned, or excessive evidence raises fixed errors.
Each collection admits up to 1,024 records and each canonical document is
limited to 1 MiB. The inventory byte total fits a signed 64-bit count.

## Focused synthetic proof

```text
python -B -m unittest discover -s tests/contracts/migration -p test_final_snapshot.py -v
Ran 10 tests in 0.070s
OK
```

The first run found two test fixture errors. The synthetic legacy export needed
a string ID, and the stale archive test needed to inject its receipt directly.
The corrected suite verifies canonical identity, exact counts and hashes,
append-only validation, stale receipts, archive reference and byte agreement,
unresolved dispositions, and detached immutable records.

A successful report covers only the supplied scope. A write freeze, a
complete authorized inventory and export, actual import and target verification,
and cutover acceptance require separate evidence.
