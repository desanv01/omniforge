# P07 source preview composition

`compose_preview_bindings` returns `None` by default. Explicit opt-in takes the
application engine, canonical evidence root and canonical preview catalog root.
It connects the catalog's two read ports to `PreviewSelectionResolver` and uses
the same engine for the existing authorized preview boundary. The application
owns source publication and supplies the authenticated `PrincipalContext` to
`preview_request`. Current case grants and committed association metadata come
from the existing case and evidence tables. The selected member and snapshot
come from the committed catalog. Revision and path claims in the proposal are
checked against those observations.

## Verification

```powershell
python -B -m unittest discover -s tests/contracts/source -p test_preview_composition.py -v
```

Three focused tests passed on Windows. The inert fixture publishes a verified
source bundle into a temporary catalog and places the original bytes in a
separate temporary evidence root. It passes the streamed proposal through the
actual catalog loaders, authorized selection, storage reader and metadata-only
preview boundary. It verifies the before and after digests, original bytes,
current session and case query parameters, disabled composition, invalid root,
stale proposal revision and revoked grant. The test supplies synthetic query
rows and drives the finite request coroutine with inline worker dispatch.

## Remaining mount

Add an optional server-owned catalog root to `create_app`, with `None` as the
default. Register a case-and-association scoped POST route only when the root is
configured. Use the engine available inside the app lifespan and the configured
artifact root to compose the bindings. The route can reuse
`Depends(event_principal)`, `PreviewResponse` and the existing `Problem` handler,
and set private, no-store response headers. Public specification and client
generation, live authentication, PostgreSQL and mounted HTTP proof remain open.
