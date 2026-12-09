# P12.09 rollback and new-work preservation contract

`verify_rollback` checks detached evidence for recovery into a separately
identified legacy destination and independent preservation of new-system work.
It reuses the final-snapshot manifests, backup declaration and integrity
receipt, and restore observation and preservation receipt.

The controller retains the exact legacy and new-system inventory manifests,
the authorized backup pins, the expected recovery observation digest, and the
expected new-work export ID, manifest digest, package digest, and package size.
The verification call accepts independently collected observations for both
inventories and the verified export package metadata. The new-system inventory
must use a separate source identity. The export must have its own ID and
package digest. The controller owns the link from those pins to the actual
storage locations and verified bytes.

The recovered inventory must match the exact legacy inventory scope and
revision. The legacy inventory ID is the backup snapshot label. The recovered
database and artifact root must match their pinned destination identities and
be distinct from the backup source. The verifier rebuilds the backup
declaration, checks the original member and byte totals, and compares the
supplied artifact references, sizes, and hashes against the recovered
observation and the existing preservation receipt.

The returned immutable receipt contains scoped inventory and package hashes,
the recovery observation hash, and exact counters. Absent evidence reports
`missing`, contradictory evidence reports `conflict`, and malformed metadata
reports `unknown` or the applicable shipped bound. A valid plan selects
snapshot restoration and separate export. Downgrade, merging new work into
legacy, and automatic activation are refused.

The contract is detached and performs no I/O. Package bytes stay in caller
custody alongside the original retained artifacts. The export receipt is
trusted metadata supplied by the export controller. Applicable package
inspection, physical artifact retention, legacy recovery, and any subsequent
operator-controlled activation require separate evidence.

## Focused synthetic verification

```text
python -B -m unittest discover -s tests/contracts/migration -p test_rollback.py -v
Ran 6 tests in 0.051s
OK
```

The array of fixtures exercises the shipped backup and preservation verifiers
with inert bytes, validates both pinned inventories, and checks missing
evidence, changed recovery or export identities, invalid metadata and
disallowed operations. An actual rollback or cutover remains unexecuted.
