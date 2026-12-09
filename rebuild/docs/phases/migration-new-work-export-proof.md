# P12.09 separate new-work export verification

`verify_new_work_export(stream, inventory=..., expected=...)` checks one
caller-owned binary stream. The caller supplies the verified final-snapshot
inventory and independently retained `rollback.ExportReceipt` metadata from
export preparation. A successful call returns a fresh immutable
`ExportReceipt` for the observed package.

The export-only format starts with the ASCII line
`omniforge-new-work-export-v1`. The next line is compact ASCII JSON with
sorted keys `export_id`, `inventory_manifest_sha256`, and `source_system`.
Both lines end in LF. The remaining bytes are the exact originals concatenated
in the canonical inventory's stable source-identity order. Entry boundaries
come from the pinned byte sizes. The inventory digest binds the individual
source keys, revisions, sizes, and SHA-256 values. A zero-byte original still
requires the SHA-256 of empty bytes. Export acquisition and the directory-based
portable evidence format have their own contracts.

The verifier rebuilds the inventory seal, validates export and source identity,
checks every original's byte count and hash, and checks the exact package hash
after observing EOF. It reuses the shipped backup bounds for member count,
member size, total payload, read chunk size, and chunks per member. Each
header line is limited to 1 KiB. Missing evidence, contradictory bytes or pins,
and unknown stream or format conditions produce fixed refusal categories.
The verifier leaves the stream open for caller settlement and retention.

## Focused synthetic verification

```text
python -B -m unittest discover -s tests/contracts/migration -p test_verify_new_work_export.py -v
Ran 7 tests in 0.014s
OK
```

The suite exercises multi-member binary originals, a zero-length original,
bounded partial reads, missing and corrupted bytes, trailing data, stale
inventory, export and source mismatch, unsupported framing, and stream faults.
It also verifies that a stream callback cannot replace the pinned package
digest. Actual export production, physical retention, and rollback execution
remain separate controller evidence.
