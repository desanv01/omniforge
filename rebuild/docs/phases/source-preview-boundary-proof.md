# P07 / E6 source preview request boundary

`services.api.source.preview_boundary.preview_request` is an opt-in handler for
an authenticated POST route with case and association UUID path selectors.
Without explicit `PreviewBindings`, the handler returns a fixed availability
error before reading the body. Bindings supply the application's engine,
configured evidence root, and a synchronous server-owned resolver with the
signature `resolve_selection(principal, case_id, association_id)`. The resolver
must return the independently admitted `SourcePreviewSelection` for those
identifiers or `None` if unavailable. It receives no body, revision or path
from the browser. A selection for another identifier is rejected.

The handler reads UTF-8 JSON through a 96 KiB bounded stream, checks content
headers and declared length, and refuses query parameters and interrupted
bodies. The shipped proposal adapter checks the closed unapplied JSON schema,
including duplicate or unknown fields, against current server observations.
The authorized resolver uses the current principal and grant, the committed
association, and the exact independently selected snapshot member.

The version 1 response contains just the before and after snapshot identifiers,
tree and snapshot digests and counts, and the selected member's before and after
digests and sizes. It confirms that application and execution are unperformed.
Its DTO has no source bodies or paths. The boundary maps expected failures to
fixed `Problem` status, category, and message fields.

## Verification

```powershell
python -B -m unittest discover -s tests/contracts/source -p test_preview_boundary.py -v
```

Four focused tests passed on installed Windows Python 3.11. They use Starlette
request streams and the real boundary, authorized resolver, range reader and
proposal preview with synthetic query rows and an in-memory evidence blob.
The checks cover the metadata-only response, disabled or missing authentication,
wrong selection, revoked grant, stale revision, a foreign envelope field,
length and media restrictions, and disconnect. The initial native asyncio
harness stalled at Windows socketpair setup. The passing socket-free harness
drives the finite request coroutine and runs the worker callback inline.

App mounting requires the existing authenticated principal dependency and a
production implementation of the trusted selection resolver. The owning route
must declare `PreviewResponse`, map `Problem` through the existing error handler,
and mark responses private and non-cacheable. App registration, the public
specification, generated client, hosted CI, and a mounted HTTP proof against
PostgreSQL and committed evidence storage remain separate.
