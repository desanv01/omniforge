# P05.07 fixed integrity worker result import

`prepare_integrity_result` accepts the fixed worker exchange result, original bounded request and attempt lease, and an independently pinned worker digest. It requires a verified reply with resolved channel cleanup. It recomputes the canonical receipt from the admitted request packet, manifest, input bytes and exact lease. Only byte-for-byte equality yields a detached `DetachedIntegrityResult`. The publication input carries the exact receipt bytes with their SHA-256, size, tool revision and receipt schema, plus the Run, attempt, fence, dispatch, lease, worker and request identities. Its metadata projection excludes the raw receipt and the original input artifact.

`import_integrity_result` makes one call to a trusted `IntegrityResultPublisher`. The slot identifies one fixed integrity output per Run. The immutable result identity binds the slot to the full detached metadata. The publisher must verify the independently current Run attempt, fence and lease under the same authority that controls reservation and visibility. If reservation and commit are separate, it must recheck currentness before making the result visible. A matching committed result can be replayed read-only through its original association ID. A different result occupying the slot conflicts. A stale attempt cannot create or finish a publication.

An interrupted port call, a pending result or an invalid acknowledgement returns `unknown` with the exact lookup key. `reconcile_integrity_result` performs one read-only lookup of that slot and result. An observed committed match returns its recorded association. A trusted lookup with no reservation reports `absent` at that observation. A pending lookup stays `unknown`. Process-control exceptions propagate, and the deterministic key calculated from `prepare_integrity_result` remains available for a subsequent lookup.

Before either callback, the importer holds the original Run UUID bits and both digest strings as independent primitives. Publication receives a fresh binding and fresh nested UUIDs. Observation receives a rebuilt key. The acknowledgement is checked against the retained primitives after exact scalar type validation. The returned key and association UUID are rebuilt from independent values. A callback that mutates and echoes its input yields `unknown` for the original lookup key if the echoed identity changes.

## Application integration dependency

The current `run_outputs` row binds `(run_id, output_key)` to `(attempt_id, fence)` and a digest, while artifact publication commits an independently keyed `artifact_associations` row. Application integration needs a persisted link from the fixed Run output slot to its exact artifact association ID and admitted result identity, with the current lease match checked by the authorized publisher at reservation and commit. The same link must drive pending reconciliation. The association and artifact must carry the canonical raw receipt and its exact digest and size. This implementation provides the detached input and the port boundary. Production publication and crash recovery remain to be verified after that join is available.

## Focused verification

From the rebuild root on Python 3.11, run the focused suite.

```powershell
python -B -m unittest discover -s tests/contracts/scheduler -p test_integrity_result_import.py -v
```

Ten tests passed on 10 December 2026. The shipped fixed worker exchanged invented bytes over an in-memory channel. An owned temporary SQLite database preserved the exact receipt across independent connections and simulated interrupted publication. The suite covered bound admission, malformed and unsettled results, concurrent exact replay, conflicting output, stale attempts, interruption before reservation and after commit, pending reconciliation, mismatched acknowledgements, callback-owned object mutation, and acknowledgement scalars with user-defined hooks.
