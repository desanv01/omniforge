# P07 / E6 authorized source preview

`services.api.source.authorized_preview.resolve_preview` accepts the authenticated
`PrincipalContext` and an application-admitted `SourcePreviewSelection`. The
selection pins the case and association revisions, selected member digest and
path, and the independently admitted snapshot and digest. The application owns
those inputs and the configured evidence root. The browser supplies the raw
proposal alone.

The resolver uses a fresh query to bind the principal and current token digest
to a read grant and the committed association in the selected case. It releases
that checkout before asking the existing evidence range reader for the complete
selected blob. The range reader verifies the blob and uses its existing
case-scoped lookup. The resolver checks the same authority and association after
the read, verifies the returned size and digest, and passes the independently
pinned snapshot and association to the proposal adapter. It checks that the
snapshot member bytes equal the storage read and observes authority and association
once more before returning preview metadata. This path supports evidence members
of 1 through 65,536 bytes. Empty evidence needs a verified storage read path that
can prove existence and the empty digest without a nonempty byte range.

## Verification

```powershell
python -B -m unittest discover -s tests/contracts/source -p test_authorized_preview.py -v
```

Three focused tests passed in the installed Windows Python 3.11 environment.
The successful fixture executes the resolver, shipped range reader, proposal
admission and source preview with synthetic association rows and an in-memory
blob. It checks query and read ordering, scope, the resulting change metadata
and the original bytes. The denial cases simulate missing authority at each
observation, stale revisions and corrupt storage. SQL execution against
PostgreSQL and actual artifact storage are outside this synthetic proof.

A mounted route needs the existing authenticated principal dependency, a
server-owned association-to-snapshot membership resolver, bounded JSON streaming,
and a response DTO limited to preview metadata. It also needs a fixed HTTP mapping
for proposal validation errors and integration coverage for current case grants,
revision changes and committed evidence storage. The response carries no source
payloads or write or execution capability.
