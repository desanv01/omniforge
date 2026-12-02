# Read-only investigator selected-search boundary

Assignment: OF-P03-READONLY-INVESTIGATOR-SEARCH-BOUNDARY-A (2 December 2026).

## Delivered boundary

`services/api/providers/evidence_search.py` adds explicit opt-in
`bind_evidence_search(case_id, selection, *, authorize, search_selected)`.
The returned callable accepts only the shipped closed `search_case` argument
object and returns detached `SearchCandidates`. Nothing wires it into an answer
loop, route or database. There are no acquisition or I/O defaults.

The trusted application supplies a fixed nonzero case UUID, a tuple of
`SelectedEvidence` metadata (association UUID, revision, SHA-256 and declared byte
length), a fresh current-authority callback and the existing authorized exact
search callable. The latter retains its shipped `(query, *, limit, cursor)`
signature. Both callbacks must belong to the same principal, fixed case and exact
selection. Selection metadata is copied at binding, including strict scalar
checks, unique associations, at most 32 items, at most 128 KiB each and at most
1 MiB total. Empty explicit selections remain supported.

Arguments cannot furnish a case, principal, selection or authority. Literal query
UTF-8 is bounded to 256 bytes; page size is 1–100. Incoming cursor context must
match the fixed snapshot and literal-query fingerprint before the port is called.
Current authority must return exactly True before search and after validation,
immediately before disclosure. Exceptions and non-boolean truthy values deny.
Port failures and invalid pages also receive a fresh authority check, so a
revocation wins over content-derived failure classifications.

Returned pages are required to be the shipped exact `SearchPage` type. A single
scalar mapping snapshot is captured for the page and each exact `Match`; validation
and projection use those captured fields. Checks include fixed case, computed
selection identity and query fingerprint, schema and coverage, selected association,
exact revision and digest, strict nonnegative half-open bounds within the selected
declared size, match length equal to literal query bytes, deterministic location
UUID, unique locations, stable ordering, at most the requested number of matches,
total at most 1000, page/cursor consistency and canonical scoped next-cursor
identity anchored at the last result. Candidate JSON is ASCII and capped at 64 KiB.
No original evidence, excerpts, filenames, query text or arbitrary port fields
are projected. All boundary errors have a fixed code/message and suppress
underlying exception display.

## Focused executed evidence

Command, using the existing interpreter with bytecode disabled:

```text
python -B -m unittest tests.contracts.providers.test_evidence_search -v
```

Only the new synthetic suite was executed. Initial run: 12 tests, two failures
in exception-context suppression checks on revoked error paths. Corrected the
fixed forbidden raise to suppress chaining; one corrected full focused run:
**12 tests passed in 0.064 seconds, process exit 0**.

Coverage includes valid overlapping literal paging, empty selection, closed
arguments and UTF-8 bound, strict trusted scope, initial denial/authority exception,
post-search revocation, fixed port failures, wrong case/snapshot/query/schema,
malformed counters, foreign association, revision/hash/bounds/location mismatch,
duplicates/order, cursor context/progress and limit, output budget, selection-copy
stability and deterministic mutation of the original page/row during final
authority checking. The latter proves disclosure uses detached validated scalars.

## Limits and handoff

These are candidates only, explicitly marked `candidate_only=True` with
`coverage=supplied_snapshot_only`. There is no range-reader, admitted-location
collection, citation registry or answer context to mutate. Possession of a
candidate or cursor grants no authority. A future answer integration must perform
its existing independent admitted-location/read and citation checks; it must not
promote these matches into those sets merely because search returned them.

The callback binding is a trusted application capability. This wrapper cannot
prove callback provenance or establish current grants from hashes or metadata.
The existing authorized exact-search port remains responsible for complete
selection admission, verified bytes, current publication/revision/grant checks,
stale selection/cursor handling and actual literal-match correctness. Caller
selection metadata must describe that same selection; changed metadata fails
closed. A fresh authority check is an observation, not an atomic lease against a
later revocation. Invocation scheduling, cancellation, aggregate provider budgets,
wire JSON parsing, routes and principal composition belong to later integration.

No database, artifact store, service, secret, provider transport, credential,
network, installation or Git operation was used. Existing dependency files were
read only. Exactly the new boundary, its focused test module and this proof are
the owned source changes. Main retains integration, independent review and CI.
