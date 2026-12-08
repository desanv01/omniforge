# Opt-in observation in the owned restore proof

The existing `run_backup_restore` runner still owns allocation, seed, dump,
bundle verification, restore, legacy checks, and final settlement. The
no-argument CLI keeps the default proof and output. Main can opt in to the same
hosted owner invocation with the exact single flag `--observe-preservation`.
Only Linux with `GITHUB_ACTIONS=true` and `GITHUB_JOB=postgres-core` admits
the flag. Existing filesystem, configuration, endpoint, and container identity
checks still apply. Other arguments fail before path or container probes.
Historical callers of `ci_environment()` still require no arguments.

In the opt-in path, the runner captures and fingerprints the source after seed
and before source disposal, quiescence, and `pg_dump`. It takes both resource
pins from the owner's already pinned fixture resources. The existing bundle
verifier still checks its receipt against the writer's receipt and runs the
corrupt-wire refusal. The exact wire and declaration that passed verification
stay in memory. The runner hashes that same wire before restoring the extracted
members and later passes it to the shipped preservation observation companion.

The restored observation runs after the legacy fixture and negative reader
checks. The owner then checks both pools, disposes its engines, and verifies
final backend quiescence before returning both receipts. A failed capture
stops before the dump. The opt-in cleanup attempts both engine disposals and
then both backend checks independently, including after cancellation. It
preserves the first work or control exception, or the first cleanup exception
if work succeeded. Later cleanup errors add fixed annotations to that
exception. Workspace cleanup follows the same rule.

On opt-in success, the legacy marker is followed by one JSON line with
`proof`, `schema_version`, `owner_settlement`, `counts`,
`verified_associations`, and SHA-256 values for the manifest, bundle, and both
observations. The line, including its newline, is bounded to 640 bytes. The
runner validates the receipt before printing either success line.

## Offline evidence

The first freeze passed five focused mock-only tests in the existing Phase 1
Python environment. They covered the default proof, opt-in ordering and exact
verified wire, capture failure, mismatched bundle receipts, and the owner pool
check. The first frozen SHA-256 values were:

| File | SHA-256 |
| --- | --- |
| `run_backup_restore.py` | `4bcf18c11183026ab4ad1cf081517f37dacabf8e7e4e4ef0e31009563b5d3a02` |
| `test_owned_restore_observation_injection.py` | `2ff6fd68143889c323ddc2cd8048ba75669c0627b5336cba4ba9f8c933e078d9` |
| `owned-restore-observation-injection-proof.md` | `e960d46f5da5ea8ee32f6d655b71ae4df91add5a704adb01916dbf71428697a1` |

The hosted-entry and cleanup revision passed all 13 tests. Added cases cover
the exact hosted flag and no-argument equivalence, early refusal in other
environments, bounded output, failure without a success marker, first
quiescence failure, cancellation, and disposal failures during a work error.

```text
python -B -m unittest discover -s tests/contracts/backup -p test_owned_restore_observation_injection.py -v
Ran 13 tests in 0.135s
OK
```

Actual hosted execution is pending. Main owns the dependent source pin in
`run_core_upgrade.py` and the resulting core-upgrade digest pin in
`run_publication_space_failure.py`.
