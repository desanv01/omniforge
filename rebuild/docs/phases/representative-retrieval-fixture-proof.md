# Versioned synthetic defensive retrieval shape fixture

This is a fixed, invented fixture for useful defensive retrieval shapes, not evidence of population representativeness or retrieval quality. No live content, case data, acquisition, provider, database, WSL, network or credential participates in preparation. Existing E3 adapters and contracts are unchanged. Main owns a later isolated real PostgreSQL paired run and delivery.

## Public handoff and scope

`infra.investigation.representative_retrieval_fixture.build_fixture()` returns a frozen `RetrievalFixture` with the shipped admitted snapshot, versioned `QueryFixtures` and separate `GoldDocumentLabels`. `compare_fixture(connection)` passes those values to the shipped public document comparison with the explicit trusted caller-owned SQL connection. It never obtains, commits, rolls back or closes that connection. The caller must supply bounded SQL timeouts, compatible PostgreSQL qualification and client/server logging that does not echo parameters or evidence. No config, filesystem or database discovery is implemented.

All records, queries and labels are immutable source declarations. `DOCUMENTS`, `QUERIES` and `GOLD_DOCUMENTS` are separate declarations. Binding gold keys to corpus-scoped document identities uses the public `document_identity` and query identity helpers; it never runs a retriever or infers relevance from returned matches. Neither backend receives labels or purpose tags. Metadata returned by `fixture.metadata()` contains hashes, counts and declared limits only. Comparison output uses the shipped bounded metadata-only document report; payloads, queries, excerpts and case identifiers are not returned. Fixture literals and invented source bytes are intentionally readable in the fixture source for independent review; they are not private acquired data.

Version `synthetic-defensive-retrieval-v1` contains exactly eight artifacts, 1,156 UTF-8 bytes and sixteen queries, within the shipped eight-artifact/sixteen-query/256 KiB bounds. Query version is `synthetic-defensive-queries-v1`; independent document gold version is `synthetic-defensive-document-gold-v1`. The contract split is `evaluation`; this does not establish an unseen holdout, training independence or statistical sampling. Each evidence revision is fixed at 1, and fixed synthetic UUIDs plus declared byte lengths and SHA256 bind the corpus. Unsupported empty/257-byte queries remain within fixture admission's 512-byte bound so shipped retrieval, rather than a fixture-wide validation refusal, records their explicit unsupported outcomes.

The eight documents model an authentication log, related endpoint alert, allowed proxy record with a misleading quoted outcome term, blocked DNS record, maintenance runbook quoting an authentication error, differently cased authentication rejection, multilingual rejection, and a decomposed-accent rejection. Documentation IP/domain strings and all events/identities are invented. There are no attachments, OCR, binary encodings, large logs, real access grants or storage admission claims.

## Independent gold reasoning

Gold means the intended relevant document set for the stated narrow query purpose, rather than merely the documents containing identical bytes. This deliberately permits misses/extras on a literal engine. The decisions below are fixed before backend execution and are not parser predictions.

| Fixture ID | Gold document keys | Judgment |
| --- | --- | --- |
| q01-event-id | auth, endpoint | Both invented observations declare the same event ID. |
| q02-host-id | auth, endpoint, proxy | All three observations identify the selected host. |
| q03-auth-phrase | auth, auth-variant | Authentication events are relevant; a quoted troubleshooting example is a decoy. |
| q04-case-variant | auth, auth-variant | Same event intent under an uppercase query; exact bytes need not match. |
| q05-exact-outcome | dns | The structured blocked outcome occurs in the DNS event. |
| q06-ambiguous-token | dns | Intended blocked-event retrieval excludes the allowed proxy's documentation note. |
| q07-process | endpoint | The related endpoint alert names the selected process. |
| q08-source-address | auth | The authentication event declares the documentation source address. |
| q09-japanese | international | The multilingual rejection declares the Japanese message. |
| q10-french | international | The same rejection declares the accented French phrase. |
| q11-composed | decomposed | Canonical-equivalence intent is relevant even when literal UTF-8 differs. |
| q12-decomposed | decomposed | Original combining-byte spelling of the same message. |
| q13-absent-id | empty tuple | No record declares the absent synthetic event; this is assessed empty gold. |
| q14-no-terms | None | Punctuation-only full-text outcome is explicitly unscored. |
| q15-empty | None | Unsupported empty literal, not an empty match claim. |
| q16-overlong | None | Unsupported retrieval query byte bound, not an empty match claim. |

Thirteen queries have gold labels; three explicitly lack scoreable gold. Supported empty, no terms and unsupported remain separate statuses. Null candidates/scores on refusal never imply zero hits. Shared counts and denominator-defined rates come from the shipped document comparison. PostgreSQL rank is only a ranked observation; the exact side is an unranked deduplicated document set after its complete bounded ranges are retrieved. PR118's independent byte-range scoring remains a different unit. No relevance ranking, latency, cost, case authority, storage, production deployment or general quality conclusion is added.

## Deterministic identities

The fixed metadata-only manifest records:

- Corpus identity: `1d7deb6d2546239f963937c8a0759c5de0b77eba47edaa51399edaed9a1010a6`.
- Query set identity: `faabb955a1aa5b315e24c8d028e06da3b354f1361888662c275d4d8e9c2e7b99`.
- Declared gold identity: `0a9488111cf9a97232e60083f0d8e8d948dd3bf46d47382f90120b24f876365c`.

The last identity is this fixture's declaration hash over gold version, corpus/query identity and sorted fixture/query/scoped-document bindings. It is distinct from the shipped comparison report's independently validated `gold_set_identity`. Changing source bytes, versions, scope, query or labels changes the corresponding identities. Stale corpus labels or a different split refuse before any backend call. Execution order follows admitted fixture IDs in the shipped comparison and repeated fixed fake-port execution produces identical canonical reports.

## Actual focused preparation evidence

On 2 December 2026 the installed pinned interpreter ran `-B -m unittest -f tests.contracts.investigation.test_representative_retrieval_fixture -v` once from the sibling root: **seven tests passed in 0.474 seconds**, exit 0, no retry. A separate pure manifest read returned the identities and counts above. No real database or external runtime occurred.

The tests exercise the actual shipped literal search and public PostgreSQL adapter/comparison. The injected fake SQL port has separately written explicit observations, deliberately including decoys. It is not a PostgreSQL parser, collation, rank or normalization emulator; those observations do not prove actual PostgreSQL behavior. The suite checks exact-case misses, quoted decoy extras, composed/decomposed misses, multibyte exact matches, assessed-empty denominator semantics, no-term/unsupported distinctions, fixed versions/bytes, deterministic metadata/order, stale-scope denial, gold blinding, result closure and no caller transaction/lifecycle operations. Changing every assessed gold set to empty leaves all SQL inputs unchanged. There are fourteen fake SQL executions for sixteen declared queries because both unsupported literals refuse before SQL. Under these controlled observations, thirteen queries are jointly assessed and coverage is 13/16; this is protocol evidence, not a quality finding.

## Main's later actual proof

Use the exact frozen fixture with an independently qualified disposable PostgreSQL connection and the unchanged shipped public comparison. Preserve the same snapshot, literal fixtures, split and independent labels; do not feed labels to SQL or regenerate labels from observations. Use the full-text adapter's pinned simple profile, deterministic rank/tie rules and PostgreSQL UTF-8/build/locale qualification. Record canonical metadata-only comparison identity, coverage/refusals and settlement, without logging parameters or raw bytes. Differences from the fake observations are actual findings, not reasons to edit labels to agree with the engine. No new runtime/controller or workflow is prepared under this three-path source assignment.
