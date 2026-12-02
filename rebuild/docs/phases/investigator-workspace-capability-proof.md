# Investigator workspace capability

2 December 2026. Source and fake-port proof only.

Before editing, sibling and delivered `services/api/app.py` both matched the
named delivered baseline SHA256
`bc7a1f8407cb4f145c1fc9c07f993e944a8af747026713405bbc7819b7ca7131`.
No Git operation was used to inspect the delivery. The existing lazy app export,
search mount and explicit source admission remain intact.

The authenticated `get_capabilities` operation adds the optional features-map key
`investigator_answer` only when the exact explicitly supplied enabled resolver
passes existing application-source admission. App construction includes the real
investigator router before returning; failed admission/mount never returns an
app. Absent injection and explicit-disabled resolver preserve the previous
capabilities response exactly, including key absence.

| Condition | investigator_answer |
| --- | --- |
| Absent or explicitly disabled resolver | Key absent |
| Explicit enabled admitted/mounted resolver; existing database and artifacts ready | status `available` |
| Same mount; either existing dependency not ready | status `unverified` |

Both included states have the same fixed reason:
`Explicit investigator answer endpoint supported; profile and case authorization are checked per request`.

This is endpoint support and existing core dependency readiness, not a profile,
secret-store, credential, provider, case eligibility or authorization claim.
There is no profile/case identifier, discovery, additional database query,
authority probe, store read or provider dispatch. It reuses the existing health
observation once per authenticated capabilities call; this observation is not a
durable promise that a later request will succeed. Existing provider capability
status is unchanged. Each answer request still performs its own admission.

## Executed focused checks

Existing pinned CPython3.11.15 environment, bytecode disabled:

```text
python -B -m unittest tests.contracts.providers.test_investigator_workspace_capability -v
```

Final result: **6 tests passed**,1.376 seconds, exit0. The first focused run had
five passes and one test error: the direct `_execute` helper correctly raised
the injected authority `Problem`, while the test expected the outer HTTP route
wrapper's translated response. Corrected only that assertion to require the
raised403 denial; all six then passed. No product behavior correction or
unchanged retry was needed.

The tests construct the actual app and inspect its mounted route/dependency
graph. They invoke the real capabilities authentication chain and endpoint with
fake SQL connections and fake dependency readiness. They cover exact default
response equality, enabled mounted support, every database/artifact readiness
combination, fixed output after a dependency exception, authentication refusal
before health, and an available capability followed by an actual mounted answer
dependency/handler invocation whose current authority is denied. No store or
transport call occurs, and checkouts settle to zero.

The SQLAlchemy engine is lazy and its connection methods are replaced before
use. No event loop, HTTP/server, actual database, credentials, provider, WSL or
Git activity occurred. This is not an ASGI transport or real-runtime proof.
No schema, OpenAPI, generated client, app registration or other source changed.
The features map already supports this optional key. Main owns review, delivery,
later mocked UI consumption and any separately released actual integration proof.
