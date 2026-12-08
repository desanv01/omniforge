# P07 / E6 source preview selection

The existing case and artifact records identify committed evidence, and the
source snapshot identifies its files. The inspected application has no persisted
record linking an association revision to one exact snapshot member. A path or
digest match alone would leave several possible members when two paths share
bytes. `SourceMemberBinding` defines the version 1 record for that relationship.
It pins the case, association and revision, evidence artifact and source UUIDs,
snapshot digest, and the member UUID, portable path, digest and byte length.

`PreviewSelectionResolver` implements the existing `PreviewBindings` callback.
It receives the authenticated principal and case and association selectors. It
uses the shipped preview authority query before calling the catalog, releases the
database checkout, and loads the binding by case, association and current
association revision. It validates every catalog field against the closed
schema and exact scalar types before comparing it with the current committed row,
loads the original snapshot by the recorded digest, rebuilds it with the shipped
snapshot validator, and verifies the exact member. It repeats the live authority
and association observation before yielding a `SourcePreviewSelection`. The
selection carries the current case revision so the preview still handles stale
browser exports. The resolver receives no proposal JSON and performs read-only
operations. Evidence sizes follow the existing preview's nonempty 65,536-byte
limit.

The persistence hook belongs where a trusted source import admits the immutable
snapshot and explicitly associates an exact member with committed case evidence.
That flow needs to persist the verified snapshot under its digest and publish an
immutable binding keyed by `(case_id, association_id, association_revision)`
once the evidence association is committed. A new association revision requires
its own binding. The app can then pass read-only catalog loaders into this resolver
and wire it to the existing preview boundary. The application needs a schema and
storage decision for that catalog and an authenticated mounted route proof.

## Verification

```powershell
python -B -m unittest discover -s tests/contracts/source -p test_preview_selection.py -v
```

The initial five checks and all six focused checks after the catalog admission
correction passed with the installed Windows Python environment.
The successful test turns a synthetic binding and current grant into a selection
and uses it through the actual authorized preview and scoped range reader with
an in-memory evidence blob. The tests also cover absent or revoked grants, a
fresh case revision, foreign and stale association metadata, wrong snapshot hash,
an identical-content alternate member, and malformed scalar values introduced
into a binding after model validation. The regression asserts that those values
cannot reach the snapshot loader. SQL execution,
durable catalog storage and a mounted HTTP route remain unverified.
