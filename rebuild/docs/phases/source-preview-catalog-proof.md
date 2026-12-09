# P07 / E6 committed source preview catalog

`PreviewCatalog` implements the source selection resolver's two read ports.
It loads the exact versioned binding by `(case_id, association_id,
association_revision)` and rebuilds the verified portable source snapshot by
digest. The binding must match its lookup key and the snapshot must contain the
exact member UUID, path, original digest and length. Readers fail closed if
either committed record is malformed, missing from an existing binding, or
inconsistent. A lookup for an absent binding returns no selection.

`PreviewCatalogPublisher` is held separately by the trusted source import
owner. It validates the supplied bundle through the existing portable verifier
and requires a synchronous `confirm_committed_member(binding)` callback to return
the exact boolean `True`. That actor must independently confirm that the selected
snapshot member was explicitly linked to the named committed case evidence.
The callback receives a detached binding. Publication uses the retained
canonical record and precomputed keys and refuses a changed callback record.
The adapter also checks exact snapshot membership before writing. The app-facing
read adapter carries no confirmation function or publication method.

Use one publisher per pre-created, reviewed private root. The service owner must
control the root and its parents and exclude other writers. The adapter uses
validated lookup keys as leaf names, refuses linked or nonregular inputs,
and checks root identity. It stages and flushes each record beside its target,
then uses no-replace Windows rename or POSIX hard linking. The snapshot is
published first. The binding is the commit marker and appears only after the
snapshot. An interrupted binding publish may leave a verified orphan snapshot.
That orphan cannot produce an association selection, and replay can finish the
binding without replacing the snapshot. Replay requires identical normalized
records. A conflicting binding under the same key is refused.

The catalog admits up to 32 directory entries, including any orphan records
or staging entries left at process interruption. POSIX reserves one extra entry
for the interval between linking the target and unlinking the staging name.
Binding records are capped at
4 KiB and bundles at the shipped 12 MiB limit. File publication and reopen were
tested. The filesystem must support the selected no-replace primitive. This
fixture does not establish power-loss durability or multiple-writer operation.

## Verification

```powershell
python -B -m unittest discover -s tests/contracts/source -p test_preview_catalog.py -v
```

The initial six checks and all eight focused checks after correction passed
with Windows Python 3.11 in disposable temporary
roots. They covered publication, idempotent replay, reopening the catalog and
using it through the existing selection resolver, conflicting publication,
confirmation denial, malformed data, missing snapshot, quota, and simulated
interruption between the two publications. The correction tests mutation of the
confirmation copy and simulates a POSIX interruption with exactly 32 entries.
The first run encountered Windows
hard-link denial in the sandbox. The passing run used Windows no-replace rename.
POSIX publication and deployment storage remain pending verification.

The production hook is the trusted source import step after the selected evidence
association is committed. It supplies the verified portable bundle and attests
the exact binding. The app can then attach only the catalog's loaders to the
existing authorized selection resolver. Production root setup, route mounting,
and actual import and storage proof remain separate.
