# P12.09 new-work export package producer

`build_new_work_export` accepts a final-snapshot inventory, its independently
retained manifest SHA-256, a separate export ID, the legacy backup ID, and a
bounded tuple of supplied originals. Each original carries its exact stable
source identity, source revision, and immutable bytes. The builder refuses
missing, duplicate, or foreign source keys and checks each revision, size,
and SHA-256 against the authorized inventory before producing a package.

The result holds immutable package bytes and an `ExportReceipt`. The producer
uses the shipped verifier's version marker and canonical header, then appends
originals in the inventory's stable source order. Input order has no effect
on the resulting bytes or receipt. The shipped backup limits bound the
member count, per-member bytes, and total original bytes. The complete wire
is assembled in memory after validation. The caller owns stream creation,
publication, independent receipt retention, and readback from retained storage.

## Focused synthetic verification

```text
python -B -m unittest discover -s tests/contracts/migration -p test_build_new_work_export.py -v
Ran 4 tests in 0.009s
OK
```

The round trip used the shipped stream verifier and covered reordered inputs,
binary and empty originals, and EOF. Refusal tests covered stale inventory
pins, reused backup identity, bounds, missing or aliased source keys, and
changed or mutable data. Actual acquisition, export publication, and rollback
remain pending.
