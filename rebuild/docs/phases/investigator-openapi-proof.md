# Optional enabled-investigator OpenAPI preparation

Assignment: OF-P03-ENABLED-INVESTIGATOR-CONTRACT-PREP-A, 2 December 2026.

## Accepted prerequisite and scope

The initial delivered PR157 factory import was blocked by its eager
`app = create_app(Settings.from_env())`. No generator was implemented against
that bootstrap. Main subsequently released the independently source-accepted
factory-only import dependency. Before implementation, sibling app.py bytes were
reverified as SHA-256
`bc7a1f8407cb4f145c1fc9c07f993e944a8af747026713405bbc7819b7ca7131`.
Its lazy legacy `:app` compatibility is never accessed by this tool.

Only three new sibling files are owned: the offline generator, its focused tests
and this proof. Existing default OpenAPI, SDK, app, settings, route, resolver,
workflows and generated files remain read only. No optional JSON or TS SDK file
was written; returned schema publication/SDK generation remains Main-owned.

## Actual optional contract derivation

`infra/core/investigator_openapi.py` imports the actual accepted `create_app`
factory, without reading Settings.from_env or constructing the legacy global app.
`build_investigator_openapi()` constructs two fresh app objects: the actual
default `settings=None` app and an actual explicitly mounted investigator app.
Neither lifespan is entered and no ASGI request is executed.

The mounted app uses an explicit fixed synthetic per-case/profile pin and bounded
budget, owner fake store/transport ports that raise if invoked, explicit synthetic
Settings and a never-connected actual SQLAlchemy psycopg Engine. The synthetic
URL has a noncredential username, no password and unusable loopback port 1. Its
DBAPI creator always raises, so it cannot connect. Its QueuePool size 5/overflow
3/pre-ping and hidden parameters satisfy the actual mount's metadata contract.
No create_engine connection is acquired. The empty engine is disposed afterward;
there is no external owner engine or database to dispose. No production-global
monkeypatch, copied app factory or alternate inferred DTO is used.

The generator checks the real effective included-route traversal used by this
FastAPI version, rather than assuming mounted routes appear as top-level
APIRoute objects. It verifies exactly one POST operation at
`/api/v1/cases/{case_id}/investigator/answer`, actual bearer dependencies,
request-scoped async-generator authentication and the existing current
`event_principal` dependency. Schema validation requires:

- Stable `answer_readonly_case_investigation` operationId.
- Required JSON requestBody equal to the shipped closed `AnswerRequest` schema;
  exactly the required UUID case path parameter, with no profile/credential input.
- Actual typed 200 AnswerResponse and typed ErrorEnvelope for
  401/404/409/413/415/422/503, retaining any additional actual inherited errors.
- Required HTTP bearer security references and the actual bearer scheme.
- No investigator path or operationId anywhere in the default app schema.

It projects only the actual opt-in POST path and the transitive closure of its
referenced component models, plus the actual HTTPBearer scheme. Missing/foreign
references or schema/dependency drift fail with a fixed error. All output data is
detached; no unrelated default operations or profile schemas are included.
`canonical_json(document)` returns sorted compact ASCII JSON plus one newline.
There are no generated timestamps/random values, owner identifiers, artifact
paths, configuration URL or credential references in that optional document.
The explicit `x-omniforge-opt-in-only` marker distinguishes this returned contract
from a statement that the operation is enabled by default.

## Focused executed offline evidence

Existing interpreter with bytecode disabled:

```text
python -B -m unittest tests.contracts.providers.test_investigator_openapi -v
```

Initial focused run: three tests, two positive-case errors. Bounded diagnosis
located the top-level route assumption; installed FastAPI source shows OpenAPI
uses `iter_route_contexts` for effective included routes. Changed generator and
test drift injection to use that same traversal. Corrected focused run:
**3 tests passed in 10.388 seconds, exit 0**.

Evidence covers identical canonical output across repeated actual factory calls,
fresh detached return data, exact actual request/response/error/auth schemas,
absence from an actual default app, all projected references resolving, no profile
schema/private synthetic dependencies in output, and fixed rejection of six
injected per-instance schema changes: open request, missing typed response,
missing security, missing dependencies, dangling model reference and default app
accidentally advertising the opt-in path. The trusted `app_factory` test seam
wraps actual create_app and alters only those temporary test app/schema instances;
it never changes production module globals.

No HTTP request, TestClient, ASGI lifecycle/server, DB connection, provider/store
call, actual secret/token, network, config file/environment lookup, install or Git
operation occurred. Synthetic Settings construction only validates the explicit
URL and canonical absolute synthetic artifact path; it reads no artifact content
or configuration. No files/directories are created by schema generation.

## Limits and handoff

This verifies schema generation and dependency metadata, not authorization or
runtime availability. Actual auth, request cleanup, grant/profile/enrollment,
selection, provider behavior and hosted app proof remain their separate reviewed
gates. The optional contract is derived from the accepted factory-only import
dependency and fails on incompatible future route/schema changes. Main must
integrate that dependency, review these exact files and own eventual optional
canonical artifact/TS SDK generation. Existing baseline schema and client output
must remain unchanged unless separately authorized.
