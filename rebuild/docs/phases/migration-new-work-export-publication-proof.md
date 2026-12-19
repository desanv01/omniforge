# P12.09 durable new-work export publication

`publish_new_work_export` accepts the producer's immutable package, the
authorized inventory and independently retained receipt, and a caller-owned
descriptor for an exclusively controlled private POSIX directory. The export
ID's SHA-256 determines the final and staging basenames. Publication uses
descriptor-relative operations and keeps the caller's descriptor open.

The publisher verifies the prepared bytes, writes a bounded exclusive staging
file, synchronizes it, and verifies the staged bytes through EOF. A hard link
publishes the final name with no replacement. The publisher then reopens the
final entry without following links, verifies the persisted bytes through
EOF, and synchronizes the file and directory before returning the receipt.
Exact replay follows the same final readback and synchronization. A conflicting
final entry remains in place and the call refuses it.

A staging entry left before publication blocks further publication for that
export ID until its owner settles it. A final entry left after the link can
be replayed if its exact bytes verify. If an interrupted publication left both
names linked, the replay accepts the extra link only when it identifies the
matching staging inode in the same directory. The replay preserves that
staging entry. An I/O or verification failure yields no success receipt. The
caller retains custody of the root and the export pins.

## Focused synthetic verification

```text
python -B -m unittest discover -s tests/contracts/migration -p test_publish_new_work_export.py -v
Ran 6 tests in 0.022s
OK (skipped=1)
```

Five descriptor-double tests passed on Windows, covering exact replay, sync
failure, interrupted staging, rejected conflicts, and staged and final
readback corruption. The POSIX temporary-directory test was skipped. WSL
returned access denied before starting its Python process. Real POSIX
filesystem verification and migration execution remain pending.
