# E9.6 / B15 scoped asset inventory reconciliation

`packages.contracts.detection.asset_inventory_reconciliation` accepts immutable
metadata for caller-supplied inventory snapshots. The caller supplies an exact
case and scope, allowed source IDs, and a comparison time. Each snapshot carries
its exact source version, original collection and expiry timestamps, coverage,
and portable case-evidence association and artifact identifiers. A canonical
snapshot digest binds those fields, the supplied artifact and provenance SHA-256
values, and normalized records. The evidence references identify the originals
for inspection. Their membership and hashes are supplied metadata. The existing
portable evidence capture parser supplies the UTC instants used for comparison.

`reconcile` accepts new snapshots in `incoming` and the preceding result's
`inventories` in `previous`. Replaying the same normalized snapshot at the same
comparison instant leaves the result equal. Exact repeats collapse, and the
result preserves historical snapshots in deterministic source, time and digest
order. Case, scope and source mismatches reject the entire input, as do collection
times after the comparison instant. The contract admits up to 32 unique
snapshots, 256 records per snapshot and 16 assertions per record. A merge beyond
the history limit fails without truncating prior evidence.

For each source that previously supplied an asset, the newest collection instant
determines its assessment. At the expiry instant the snapshot becomes stale. A
newest collection with multiple distinct snapshots is ambiguous while any of
them is fresh. The assessment links all those snapshots and leaves their contents
available for inspection. A fresh, unambiguous snapshot that omits a previously
reported asset gives source-local absence for complete coverage and unknown for
partial or unknown coverage. An explicit `retired` record yields a retirement
report from that source. Retirement history remains available if the asset
reappears. Current presence and current retirement across sources are shown as a
conflict. Earlier snapshots remain inspectable when a newer stale, ambiguous or
incomplete snapshot provides no current claim.

Active records retain operator-entered, observed and inferred assertions and each
assertion's supplied integer confidence. Conflicting property and relationship
claims preserve every value and its source reference without assigning a winner.
Supported properties are label, kind, owner and environment. Supported
relationship claims are associated with, contains and depends on, with explicit
present or absent values for the opaque related identity. A linked identity alone
creates no asset record and confers no execution authority.

## Verification

Run from the rebuild root using the installed Python environment.

```powershell
python -B -m unittest discover -s tests/contracts/detection -p test_asset_inventory_reconciliation.py -v
```

All 12 focused synthetic checks passed on Windows with Python 3.11.15 and the
installed Pydantic 2.13.4. They cover repeated and reordered imports, original
reference retention, freshness and late data, foreign rejection, source and
assertion conflicts, source-local absence, unknown coverage, explicit retirement
and reappearance, and input and history bounds. The verification used in-memory
fixtures. Independent review at the frozen hashes and delivery CI with the locked
dependencies are pending. A product entry point would need to verify the
caller-selected case, scope and evidence associations before using this contract
and separately persist the admitted history if required.
