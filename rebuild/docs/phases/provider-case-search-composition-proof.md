# Current-authority case investigator search composition

Assignment: OF-P03-CURRENT-AUTHORITY-CASE-SEARCH-COMPOSITION-A, 2 December 2026.

## Delivered composition

`case_answer` adds explicit `include_search=False`, `search_selection=None`,
`search_engine=None` and `evidence_root=None` keyword arguments. Search requires an
exact boolean opt-in, a server-owned exact `PrincipalContext`, a fixed UUID case,
a trusted tuple of exact `SelectedEvidence` metadata, an explicitly injected
engine and an absolute `Path` evidence root. These are application capabilities,
not model/request-selected scope. No route, generated contract or schema changed.

Principal/case scalars are copied. Selected metadata is copied and passed through
the delivered bounded `bind_evidence_search` validation. Its exact association
selection is bound to the shipped `bind_exact_evidence_search` using the same
copied principal/case, engine and copied absolute evidence root. That binder
retains complete-selection admission, revision/hash/size and publication checks,
verified whole-byte reads and post-read observation. The provider boundary
retains snapshot/candidate validation and its own pre/post authority checks. The
answer loop receives an explicit `CaseEvidenceSearch` capability. No callback
implicitly discovers an engine, credential, principal or root.

Search mode composes a fresh SQL principal/token/case-grant observation with the
caller-supplied profile authority callback. Thus the existing answer authority
checks also check this current principal before secret lookup/dispatch and before
disclosure. The same fresh SQL observation is supplied to the candidate boundary.
It uses the shipped `AUTHORITY_SQL` on short, caller-engine observation connections.
Each checks `closed is False` and `invalidated is False` before the isolation getter,
requires READ COMMITTED, and checks those lifecycle flags again before SQL. Results
and observation connections close in all paths. Observation failures deny.

Search-only mode does not use the optional listing connection. Combined listing
and search requires `connection.engine is search_engine`, so both modes refer to
the same core engine and copied principal/case. Listing still uses the supplied
non-concurrent caller connection; this composition never commits or closes it.
The injected engine is never created or disposed here. Search observation
connections are separately owned and returned; the shipped exact-search binder
also owns its short observations and verified-reader connections.

Isolation observation may issue PostgreSQL SHOW through SQLAlchemy. Dialect
cleanup can end an idle preflight observation transaction. Closing an owned
observation connection may roll back its read transaction. These are not claims
of zero SQL or zero transaction lifecycle. Existing listing preflight still
precedes the answer's authorization/cancellation/clock. Search composition itself
binds callbacks without SQL/file acquisition; its initial fresh grant observation
occurs in answer profile authorization after the answer clock starts and before
the first loop cancellation checkpoint, preserving that entry-point ordering.
Synchronous callbacks cannot be interrupted while they run.

No admitted range IDs or citation state are added. Search remains candidate-only;
the delivered answer loop retains its shared budget, cancellation, error and
admitted-range/citation checks. Default mode bypasses all optional dependencies;
artifact-list-only mode retains its existing behavior.

## Executed focused contract evidence

Using the existing interpreter with bytecode disabled:

```text
python -B -m unittest tests.contracts.providers.test_case_investigator -v
```

One focused module run: **15 tests passed in 0.135 seconds, exit 0** (seven earlier
listing/default/lifecycle tests and eight new search composition tests). The new
tests use the actual exact-search and candidate binders with synthetic observation
connections, an injected synthetic reader, fake transport and fake secret store.
No real database, file reader, provider or credential is involved in these tests.

Evidence covers fixed principal/case/root and exact selection forwarding, fresh
authority before secret lookup, invalidated observations before isolation getter,
strict opt-in/metadata inputs, default opt-out, stale selected metadata, revocation
and cancellation after a synthetic reader returns, same-engine combined listing
and search, preserved caller connection and returned observation connections,
cleared synthetic secret buffers and refusal of the actual candidate citation.

## Prepared PostgreSQL fixture — not executed

`tests/integration/provider/case_evidence_search.py` has no runner, configuration
discovery or engine creation. Main must inject `CaseEvidenceSearchCoreProof.engine`
with an owned disposable engine; an optional `artifact_root` is only the parent of
a new per-test private temporary tree. It reuses the shipped synthetic core-search
setup without inheriting/import-exposing that fixture's test methods. Existing
original rows/schema are preserved; exact post-setup row multisets and all seeded
artifact bytes must remain unchanged; checked-out connections must return to zero.
Only the fixture's private temporary tree is cleaned. New synthetic rows remain
for Main's inspection. No baseline row or artifact is deleted.

Exactly three designed cases:

1. Actual PostgreSQL current authority, shipped exact-search binder and verified
   SQL/file/whole-hash reader through `case_answer`; fake model/store only.
   Verifies multibyte bounds, candidate metadata/redaction, usage and charging.
2. The actual deterministic returned candidate location ID, digest and bounds
   cannot become a range or citation in the empty admitted answer context.
3. Wraps the actual verified reader only to commit deletion of this new fixture's
   grant after the last real byte read and before its return. The binder and
   composition must refuse disclosure with one fake model call, no tool message,
   retained usage and zero admitted reads. Finally restores only that exact prior
   synthetic read-only grant. It never replaces actual reader bytes.

Executed only AST parsing and inert unittest module discovery: **syntax_ok,
discovered=3, engine_unset=True, exit 0**. No setup/test method or PostgreSQL/file
operation ran. Actual fixture behavior remains unproven until Main's separate
runtime release and evidence. No current PostgreSQL acceptance is claimed.

## Scope and handoff

Only the assigned composition module, its contract-test module, new integration
fixture and this proof changed. Existing binders, readers, answer loop, app routes,
shared workflow/generated/schema source and unowned fixtures stayed read only.
No DB, network, live model, actual secret store, credential, installation, service
or Git operation occurred. Main owns independent review, integration, required CI
and the eventual real PostgreSQL execution. Current authority is an observation,
not an atomic lease against revocation after its final check. Caller still owns
profile/context consistency, engine/root trust, execution timeouts and runtime
resource allocation.
