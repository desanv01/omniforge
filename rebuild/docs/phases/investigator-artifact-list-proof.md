# Published artifact listing capability

Standalone list_case_artifacts capability consumes shipped typed paging arguments
and an externally furnished immutable ArtifactListContext. Case/principal/grant
authority is never selected by request arguments. Reader signature is
read_page(limit, cursor) -> shipped ArtifactPage; it must already be bound to the
authenticated principal and exact context case, select committed artifacts only,
use stable bounded paging and enforce current grants/cursor scope. This slice
does not bind or change the core HTTP/database listing, which may have different
publication filtering and requires a later explicit adapter.

Fresh trusted authorize() must return exactly True before reader invocation and
again immediately before returning the detached result. Exceptions deny. These
action-boundary checks do not provide atomic revocation or interrupt blocking
callbacks. Reader failures use fixed reader_failed; invalid arguments use fixed
invalid_arguments; invalid pages use fixed invalid_page. No raw error detail.

At most requested limit1..100 rows are accepted, with bounded opaque cursor syntax.
Reject foreign-case, duplicate association, noncommitted, malformed typed metadata,
empty nonterminal or nonadvancing page. No partial success/filtering alters paging.
Actual cursor ordering/authority is the trusted binding's duty; syntax does not
authenticate it. Rows must be ArtifactAssociation and page ArtifactPage.

The frozen output projects only association id, artifact_id, source_id, sha256,
bytes, media_type and revision, plus next_cursor. No original names, warnings,
timestamps, raw excerpts, source paths, credentials or hidden fields are returned.
Field lengths/types and100-row maximum bound serialized output. Immutable copied
items cannot change when caller-owned source rows mutate. Metadata equality/hash
does not prove original bytes or authentic provenance.

Focused synthetic suite uses callback-owned supplied rows only. It exercises
positive paging/projection, pre/post-reader stale authority, foreign case and
unpublished rows, scope/limit refusal, page size/duplicate/cursor/metadata failures,
terminal empty page and sanitized reader errors. Command from sibling source root:

```text
python -B -m unittest discover -s tests/contracts/providers -p test_artifact_list.py -v
```

No actual core grant/query/storage/provider/transport/credentials/network/service
is invoked. Existing typed arguments, routes, answer and storage remain read-only.
Main review/delivery and actual core binding/integration remain separate gates.

Executed once with the existing prepared interpreter:6tests passed in0.008s,
exit0. No failed/repeated run or real callback integration was performed.

## Snapshot correction

The reader DTO is shared mutable input. Capture next_cursor once and one items
reference, then take at most limit+1 rows into a tuple and validate that snapshot's
length. Validate each row's case/publication/version and projected metadata from
one copied scalar mapping, rather than rereading row attributes after validation.
Return only that captured cursor and detached metadata. Publication field must be
an ordinary string. Existing authority rechecks, errors and paging semantics remain.
This is a detached observation, not an atomic database/filesystem snapshot promise.

Deterministic regressions mutate page cursor/items during cursor validation and row
case/publication/hash/ID during projection validation, without threads or timing
races. Returned fields stay the validated snapshot, never unchecked later values.
Main preserved v1; the initial6test result above remains historical evidence.

Corrected focused suite executed once:8tests passed in0.007s, exit0. No failed or
repeated run; only the same three assigned files changed.
