# Supplied source snapshot contract v1

1 December 2026. OF-P07-SOURCE-SNAPSHOT-A implements a bounded offline callable over supplied synthetic tree entries. `build_source_snapshot(SourceTreeRequest(...))` verifies the whole set before returning one frozen `SourceSnapshot`. The implementation reuses the existing portable evidence `Artifact`, `Provenance`, capture parser and metadata policy. Imports use the normal `packages.contracts.source.snapshot` namespace from the rebuild root.

## Input and path policy

Each immutable `SourceFileInput` contains logical path, immutable bytes, declared SHA256 and length, kind `file` and strict boolean executable bit. `SourceTreeRequest` includes schema1, a supplied provenance model, optional capture lexeme and enumeration `supplied_set` or `asserted_complete_tree`. The enumeration and commit/revision fields preserve caller assertions. Integrity status `verified_supplied_bytes` identifies the bytes this callable checked.

Limits are64files,1MiB per member,8MiB total member bytes and64KiB canonical input metadata. Count, types, path policy and lengths are checked before content hashing. Aggregate length counts duplicate bytes at every path. Inputs are already materialized by the caller. Immutable tuple/bytes types keep acquisition and producer ownership outside this interface. The metadata cap is an additional defensive check. The individual field/count limits already constrain ordinary valid metadata below it.

Paths use1–240 ASCII characters, slash-separated segments of1–100 characters. Segments admit letters, digits, dots, underscores, hyphens and interior spaces. Empty/traversal segments, absolute/drive/UNC paths, backslashes, colons, percent escapes, controls, Unicode, leading/trailing spaces, trailing dots, Windows device basenames and `.git`/`.hg`/`.svn` components refuse. Duplicate/casefold paths, file-versus-directory prefix collisions and inconsistent directory case spellings refuse regardless of input order. A valid path retains its exact spelling. Unsupported kinds have a fixed refusal.

File bytes remain exact, including binary bytes, BOM, CRLF and embedded NUL. Hash or size disagreement rejects the full request. Empty trees and files are valid supplied sets. The contract supplies fixed error codes/messages and optional numeric entry indexes. Error text excludes supplied paths, file content and caller exception strings. Unknown path lookup has a fixed `unknown_path` error.

## Identity recipe

Canonical records use UTF-8 JSON with sorted keys, compact separators, ASCII escaping, finite JSON values and no trailing newline. Accepted paths are sorted by ASCII spelling.

The tree record contains `domain=omniforge-source-tree-v1`, `schema_version=1` and a `files` list of `{path,kind,executable,sha256,bytes}`. Its SHA256 is `tree_sha256`. The literal empty-tree canonical JSON is:

```json
{"domain":"omniforge-source-tree-v1","files":[],"schema_version":1}
```

Its independently prepared SHA256 is `0d19e2683f8e383e4304c6f53554918fbb10fd3c188856c974700adef1154ca1`.

The snapshot record contains `domain=omniforge-source-snapshot-v1`, `schema_version=1`, `tree_sha256`, the complete validated `provenance`, `capture` and `enumeration`. Capture fields are `captured_at`, `captured_at_original`, `captured_at_offset` and `captured_at_provenance`. UTC uses six fractional digits and `Z`. Missing capture has null values and unknown provenance. The snapshot record SHA256 is `snapshot_sha256`. Equivalent UTC instants with distinct supplied lexemes preserve their different snapshot identities. Content/path/executable changes alter tree identity, while provenance changes bind a new snapshot to the same verified tree.

Provisional UUIDs use UUIDv5 with `NAMESPACE_URL` and the following names:

- `urn:omniforge:source-artifact:v1:<sha256>` for a content blob
- `urn:omniforge:source-snapshot:v1:<snapshot_sha256>` for the snapshot
- `urn:omniforge:source-entry:v1:<snapshot_sha256>:<path>` for a file entry

The full digests remain content/snapshot identity. Conflicting material assigned the same UUID within a build refuses. Equal hashes with unequal supplied bytes also refuse. Identical bytes at distinct paths share one blob and retain separate members. The metadata projection exposes total member and distinct content byte counts and content-addressed references.

## Ownership and evidence projection

The admitted result uses frozen records, tuples and immutable bytes. Provenance fields are copied and revalidated from the caller model. `metadata()`, `artifact_models()` and `provenance.to_model()` return fresh projections. Mutating a projection or caller model leaves the admitted snapshot intact. `content_for(path)` requires the exact admitted spelling.

Portable artifact projections validate against the existing `Artifact` model and use `blobs/<sha>`. Their deterministic UUIDs are provisional for this standalone format. Durable consumers must map content onto authoritative DB IDs and create associations using current grants and case context. A file path stays logical manifest metadata, and an association's display filename can use its basename. The snapshot supplies no authoritative case, association, capture observation, imported-at time or evidence location. Future integration creates locations against its actual associations.

Supplied completeness is recorded without independently enumerating any repository. Future source capture must establish roots, links, changed-file handling, actual revisions, licenses and omitted coverage. Later parsers/scanners must bind their own versions and supported semantics. Future patch application must check the expected snapshot/revision. Durable publication/recovery and UI integration remain phase dependencies.

## Executed focused verification

Existing CPython3.11.15, MSC19.44,64-bit AMD64 and Pydantic2.14.1 were observed. From the rebuild root, the exact focused arguments were:

```text
python -B -X faulthandler -m unittest discover -s tests/contracts/source -p test_snapshot.py -f -v
```

The existing pinned interpreter ran this new module once. **12 tests passed in0.030s, exit0.** All twelve method results were `ok`. There was no failing or repeated test invocation.

The suite checks hand-counted three-member/two-blob bytes, a golden empty-tree digest, deterministic ordering, content/path/executable versus provenance/capture identity changes, complete failure on a bad later member, portable path and directory collisions, exact count/byte boundaries, strict types/kinds, binary bytes/empty members, supplied capture and metadata refusal, immutable/fresh projections, injected UUID collision refusal and successful operation while selected filesystem/process/network entrypoints are trapped. The traps and synthetic fixtures cover this callable's focused behavior. A future acquisition or integrated workflow needs its own evidence.

Source and tests are ready for independent review and Main's Git/CI delivery. Whole Phase7 and the source acquisition, scanner, database, durable import, filesystem race, line-navigation and UI gates remain open.
