# Investigator workspace capability PostgreSQL proof preparation

2 December 2026. **Prepared, not executed.** Main owns the intended-head hosted
PostgreSQL/ASGI run and its acceptance. No workflow or product source changes are
part of this fixture delta.

Sibling and delivered `tests/integration/core/investigator_app_http.py` both
matched SHA256 `8f583f368bc3194efd6c81841564981ebbe78a7a5089297bf800ea5bce54b98a`
before editing. The four existing test method names and original answer/revocation
assertions are retained. There is no added test method or host job.

Prepared assertions exercise actual authenticated GET `/api/v1/capabilities`
through the existing TestClient and injected real PostgreSQL engine:

- Test01 keeps its original unconfigured absent/disabled answer checks. Separate
  configured core contexts within that method check absence of the optional
  `investigator_answer` key for absent and explicitly disabled resolvers.
- Test02 checks `investigator_answer` has status `available` and the exact fixed
  endpoint-support reason before its original explicit answer/search proof.
- Test03 observes the same available support through the seeded read-granted
  principal, then retains the original denials including that principal's lack
  of sufficient answer authority. Capability availability does not confer it.
- Test04's committed callback revocation and scoped grant restoration are intact.

The GET helper requires schema_version1, the exact feature-key set, only status
and reason fields, existing ready cases/artifacts and unverified provider status.
It rejects reflection of synthetic bearer preimages, credential reference, case
or profile IDs, artifact text/name and temporary root. Provider-call and secret
read counts must remain unchanged across GET, and checkouts must settle to zero.

Only an empty mode0700 `staging` directory is added beside existing `blobs` under
each fixture-owned TemporaryDirectory. Cleanup still verifies original row
multisets, exact read-only seeded snapshot, schema, migration, blob names and
bytes, and zero checkouts. It additionally requires staging to remain empty and
the root to contain exactly blobs and staging. Existing temporary-root cleanup
owns removal; no outside write or broader artifact-root initialization is added.

For absent/disabled authenticated inspection, the helper's explicit `core=True`
uses the owner-injected engine through a patched engine factory. It creates no
second engine. Those app lifespans own their injected factory result, so the
fixture intercepts and asserts exactly one disposal request while retaining the
outer harness-owned engine. Existing enabled contexts still prohibit app
disposal of their explicitly borrowed engine; original unconfigured contexts
still prohibit construction/disposal. Actual final harness disposal is unchanged.

Executed verification was standard-library AST parsing and in-memory compile
only, using the existing CPython3.11.15 with bytecode disabled: exit0. Comparison
against the delivered AST confirms the exact same four test-method names/order.
No fixture import, test discovery execution, TestClient, HTTP, database, service,
provider, credential, WSL or Git operation occurred in this worker. Main must
execute all four methods at the intended head with the accepted capability app
delta before claiming actual PostgreSQL or HTTP proof.
