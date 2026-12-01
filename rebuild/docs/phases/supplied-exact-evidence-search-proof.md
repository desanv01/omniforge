# Supplied exact evidence search — OF-P10-SUPPLIED-EXACT-EVIDENCE-SEARCH-A

1 December 2026. Implemented/frozen for independent review/Main delivery.
This passive pure boundary searches only explicitly supplied complete UTF-8
evidence bytes. It performs no acquisition, storage/query or external search.

`SuppliedEvidence(case_id, association_id, revision, sha256, declared_bytes,
original_bytes)` admits canonical nonzero UUID strings, a strict positive revision
up to2^63-1, lowercase SHA256, a strict declared length and immutable exact bytes.
It verifies actual length/hash and decodes the entire input as strict UTF-8 before
admission. Mutable bytes, undecodable data and C0 controls other than tab/CR/LF
refuse; no lossy decoder fallback. Empty whole text is supported. Original bytes
are not normalized, newline-converted or included in automatic record repr.

`Snapshot(case_id, items)` requires a materialized tuple of at most32 exact supplied
records, each belonging to that case, without duplicate association IDs. Each
member is at most128KiB and aggregate bytes at most1MiB. Association duplicates
refuse even if their bytes are equal. SHA256 snapshot identity binds case plus
sorted association/revision/hash/declared length metadata. The frozen snapshot
retains immutable original bytes; changes to content/revision/case invalidate it.
The contract does not authenticate who supplied the case or prove publication.

`search(snapshot, query, limit=25, cursor=None)` performs exact case-sensitive
literal matching using encoded UTF-8 bytes. It does not interpret regex, fold case,
normalize Unicode, translate whitespace, infer language or return excerpts.
Valid UTF-8 query bytes cannot start inside a continuation sequence of admitted
valid text; each result is an exact half-open raw byte range. Overlapping matches
are included. Query must be a nonempty scalar string of at most256 UTF-8 bytes,
using the shipped typed search_case argument policy: blank-only queries, C0 controls and DEL refuse. Valid supplementary characters are supported and
explicit surrogate code points refuse. The whole-text input policy still permits
tab/CR/LF in the original evidence; their presence does not normalize byte offsets.

## Bounded result and paging

Matches are ordered by canonical association ID then increasing byte start. Each
frozen match carries association ID, revision, content digest, start/end and stable
location ID. A versioned UUID5 location identity binds case, association, revision,
digest and range. The shipped evidence Location DTO validates half-open byte-range
semantics with encoding=None. Its validation is metadata consistency, not live
storage access or acquisition. Every end is within the verified original bytes.

The page exposes case/snapshot identity, query fingerprint, tuple matches, total
matches within this admitted snapshot, has_more/next_cursor, schema1 and coverage
supplied_snapshot_only. There is no raw query, bytes, original text or excerpt in
the result. Canonical JSON is deterministic and portable. Metadata IDs/digests
remain visible; this is not an authentication or secret-identification layer.

Page limit is a strict integer1..100. The search scans only the admitted byte total
and permits at most1000matches per query. It refuses the whole query with match_limit
on the1001st match, including on an initial page request, rather than returning a
truncated view claiming completeness. There is one initial bytes.find per artifact
and one follow-up per admitted match (including the final miss or excess-match
discovery). Thus at most32initial+1000follow-up finds are made in one call, over
at most1MiB whole text with a256byte literal; each page repeats this bounded
enumeration. This is an input/work bound, not a
wall-clock performance guarantee. Larger inputs/queries need a later profile.

Cursors are canonical URL-safe base64 of49raw bytes: one version1 byte, the full
32byte SHA256 context (snapshot identity plus query fingerprint), and16UUID anchor
bytes. The canonical token is68characters, within the shipped search_case cursor
limit100. The shipped parse_tool_arguments validates the complete query/page/cursor
argument shape, followed by exact binary length/version/context/canonical spelling
checks; the anchor must exist in the newly enumerated admitted match set. Changed
case, revision, content or query refuses stale_cursor without a page. Invalid or
unknown anchors, version, encoding and extra bytes refuse. Page size may change
between requests because it does not alter the search context.

A cursor is a caller-controlled navigation hint, not signed authority. Selecting
another valid anchor in the same admitted context merely changes navigation; it
cannot authorize a different case or stale snapshot. Search results likewise do
not grant citation/read eligibility. Authoritative case grants, publication,
deletion, live revision checks and accepted read capability binding remain later
application responsibilities. An old supplied snapshot stays an old supplied
snapshot; without a refreshed source this function cannot discover external change.

No matches means absence only in these supplied whole-text members, not a complete
view of a real case. `total_matches` is not a case-wide authoritative count. Stable
location identity does not establish that a corresponding stored Location row
exists. No operational or assessment verdict follows from the IDs or search.

## Actual focused synthetic evidence

Existing CPython3.11.15, one focused Windows-compatible module:

```text
python -B -X faulthandler -m unittest discover -s tests/contracts/investigation -p test_exact_search.py -v
```

Actual workspace invocation used its full sibling directory. **7tests PASS
in0.332s, exit0**, no skips/failures/retries/installs or existing-suite repeats.
Only supplied synthetic immutable bytes were searched.

Fixtures verify two multibyte rocket matches at raw ranges[2,6) and[7,11) and compare
actual original-byte slices, preserving CRLF. Other cases check overlapping literals,
regex punctuation without interpretation, case and composed/decomposed differences,
stable multi-member/page ordering, exact five-match pagination, immutable outputs,
stale query/case/revision/content/anchor/version/encoding refusal, foreign case and
duplicate associations, declared size/hash, mutable/non-UTF8/binary refusal,32member/
128KiB/1MiB/page/query/match bounds and no partial result on a capped query. Sensitive
query/content markers are absent from canonical results and fixed error text/repr/
formatted traceback. The caller test fixture keeps sensitive literals off failing
call-site source lines so it tests reflection rather than Python source display.

Only exact_search.py, test_exact_search.py and this proof were authored. Evidence
DTOs and all existing sources remain read-only. No DB/API, live data, network,
external search/model/provider, scanner/target, install, runtime service, Git or
hosted operation occurred. Main owns review/integration/required CI. Full OF-P10
product search and authoritative evidence disclosure remain separate releases.

## V2 shipped typed search/cursor correction

Independent review identified that v1 did not call the accepted search_case typed
parser, admitted blank/control queries that parser refuses and emitted cursors
longer than its100character bound. Main preserved the exact v1 source/test/proof;
the initial seven-test result above remains evidence only for its earlier scope.

Search now reuses parse_tool_arguments('search_case', ...), keeping its strict
query/page/cursor policy plus the narrower256UTF8byte query limit. Invalid search
arguments and stale cursors use fixed ExactSearchError without retaining typed
validation diagnostics. The cursor changed from JSON metadata to the versioned
49byte binary layout described above; full context and UUID anchor are retained,
not shortened hashes. There is no new authority/signature claim or accepted cursor
fallback. Existing v1 cursors do not pass the v2 admission/layout checks.

The multibyte/CRLF fixture now searches valid alpha text adjacent to CRLF and
verifies the untouched following bytes; it no longer submits a disallowed CRLF
query. Added direct blank/control query admission refusals and the tighter byte-
versus-character cap regression. Generated68character cursors are explicitly
admitted by the shipped typed parser before use in the paging tests; changed
version/context/anchor/extra-byte and all original snapshot/query/case checks remain.
The work bound above now counts initial finds per artifact plus follow-up finds,
rather than claiming a total bounded solely by returned matches.

Exactly one changed focused module run with the same existing interpreter/command:
**8tests PASS in0.387s, exit0**, no skips/failures/retries or unrelated operations.
Same three files are frozen as v2 for review/Main delivery. Shared typed arguments,
evidence DTOs, live/API/storage/provider/authority behavior remain unchanged.
