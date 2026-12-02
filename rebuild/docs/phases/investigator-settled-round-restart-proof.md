# Synthetic application-owned settled-round restart bridge

OF-E1-APP-OWNED-ROUND-RESTART-SEAM-A, 3 December 2026. Prepared for independent review; no app integration or framework runtime acceptance is claimed.

## Exact scope and dependencies

Only the new `services/api/providers/settled_round_restart.py`, `tests/contracts/providers/test_settled_round_restart.py`, and this proof are owned. Existing answer, metadata admission and SQLite sources were read and left unchanged. Their observed SHA256 pins are:

| Dependency | SHA256 |
| --- | --- |
| services/api/providers/answer.py (reviewed PR168 real round) | 1eb2a1fcb0cfb27f39b4398e54bfe5d5129f08acaadf7eddbb0540b481766f3b |
| services/api/providers/settled_investigator_checkpoint.py | c007997a1366002de1ba0adfc3c165c43b3fc547c0ab161f094ef8f223c917ba |
| infra/investigation/settled_checkpoint_store.py | 5ddb0bd8551da2d10a788300e5fc8eef7eee7c2ffba2043034c2487df12e2354 |

`start_owned_round` creates the actual private answer state. `advance_owned_round` calls the shipped `_advance_answer_round` once, with newly supplied live dependencies. `record_owned_round` serializes a completed nonterminal real round, independently verifies admitted reads, and commits through the shipped SQLite store. `consume_and_advance` applies the shipped metadata admission, commits exact-head consumption, reconstructs the actual state with independently proven read IDs, rechecks authority and clock, and advances that same shipped primitive. The normal `answer()` driver/default app is untouched. This is coupled to the observed private round layout and requires review on changes to that dependency.

## Closed body and proof requirements

The canonical ASCII JSON body is version 1, kind `lab17-settled-round-v1`, at most the existing 128 KiB store limit. Unknown fields, duplicate keys, noncanonical encoding and invalid counters are rejected. It carries the binding digest, round signature, clock-domain digest, exact original float start in hex, actual reservations/charges and reported/unknown usage entries, tool bytes and settled transcript. The transcript has its original input-budget bound. This deliberately narrow synthetic body is not a general import/export or public restore format. It contains supplied evidence/tool conversation data; it is private and must never be published as telemetry.

No serialized `seen`, candidate IDs, callable, credential value, raw bearer, grant or external handle is adopted. Tests check the actual produced body excludes the synthetic secret, credential reference and bearer digest. Arbitrary model text is not claimed to be a universal secret sanitizer; only the supplied synthetic fixture is admitted here.

Required external ports have no production defaults:

- `ClockObservation(domain_sha256, absolute_seconds)` must come from an owner-verified same absolute monotonic domain, including across a future separate process. The saved digest is compared to a fresh observation, never treated as proof on its own. The original start must exactly equal the binding's milliseconds, and original start plus wall budget must exactly equal its deadline. No clock rebasing, rounding extension or new deadline is allowed. Missing, changed, nonfinite, negative or expired observations refuse before dispatch. Live checks continue through the real round.
- `current_authority(principal, binding)` freshly checks the exact current full scope. Shipped admission may canonicalize selection order; authority compares the semantic binding digest. It is checked before/after observations, inside consumption, after independent provenance, and through the real round's profile authority boundary. It is an observation, not a lease. Actual cancellation remains the shipped terminal result and preserves settled usage without another dispatch.
- `read_receipts(query)` supplies independent application-owned `VerifiedReadReceipt` records for that operation/round/tool-call/current admitted location/association revision and actual range-byte digest. The bridge matches these against actual settled read messages, current admitted locations, fixed selected association metadata and SHA/bounds, then reconstructs citation eligibility from that intersection. Search/list matches grant nothing. Receipt objects must be exact closed dataclasses; forged callback errors become fresh fixed unavailable errors outside exception handlers, without cause/context diagnostics.

The caller supplies a fresh exact binding, current principal, trusted profile/context and live ports per use. No raw bearer or callable authority is retained in the stored state. A changed profile, case, principal, revision, selection, policy/tool/prompt/adapter binding or current location signature cannot be silently re-adopted.

Consumption is committed once before state restoration or the next dispatch. A subsequent missing proof/cancellation/failure spends that checkpoint; it cannot be retried. Corrupt/foreign/stale-head/already-consumed checkpoints refuse without dispatch. Unknown/in-progress/unsettled or terminal live state cannot be recorded as a resumable round. There is no replay, cleanup or retry claim.

## Actual focused evidence

Command, using the existing interpreter from the sibling checkout:

```text
python.exe -B -m unittest tests.contracts.providers.test_settled_round_restart -v
```

Final result: **11 tests, 0.574 seconds, OK**, exit 0. The suite uses actual isolated caller-owned SQLite files, the actual admission/store and real answer round, an actual supplied-evidence exact-search implementation, synthetic read authority/provenance, fake secret port and scripted model transport. No HTTP server, external provider, real secret lookup, PostgreSQL, framework, WSL, install or Git was used.

Lab-17 performs a metadata-only search round, an admitted two-range read round, a committed cut/reopen, and a final answer round. The final result equals the uninterrupted actual `answer()` path, including answer, usage and reported measurement provenance. Total dispatches remain 3, range reads 2, reported input/output 60/30, and tool-byte charge 65564; prior charges/reservations and start 0 are retained. Repeated consumption adds no dispatch/secret lookup/read.

Focused cases additionally cover an actual newer SQLite head; corrupted and foreign queries/body; an injected forbidden serialized `seen` field; missing/wrong/expired/rebased clock; absent/tampered independent receipts; a candidate UUID substituted for an admitted read; forged callback diagnostics with no retained context/cause; current authority revocation before admission and during provenance; unknown live settlement; and current cancellation with the exact existing `canceled` terminal and unchanged prior usage. Every refusal helper checks zero additional dispatch/secret lookup/read.

Preserved verification history: an initial recovered 8-case run failed one fixture assertion because its fake authority compared original selection tuple order against the admission's canonical order. The fake was corrected to compare exact semantic binding digest; no authority contract was relaxed. The subsequent 9-case run passed (0.516 seconds). Adding revocation/cancellation tests exposed one test assertion using `error.code` instead of the actual string error contract (11 cases, one error, 0.577 seconds); corrected to the shipped `canceled` string. The final 11-case run above passed. A bounded diagnostic used a manually constructed fixture and exited without its unittest cleanup; its process released the connection and temporary SQLite cleanup was deferred to process exit, which reported a Windows open-file cleanup error. The ordinary suite uses registered connection-first cleanup and completed successfully. No user data was involved and no destructive cleanup was attempted.

## Explicit remaining gates

### Independent P2 correction: reentrant profile observation

The original 11-case result above is retained. Review identified that the wrapper checked fresh checkpoint authority before calling the existing profile callback, but that callback could revoke authority and return its stale `True` immediately before transport dispatch. The wrapper now requires exact `True` from the profile callback and then freshly rechecks checkpoint authority before returning `True`. False values and ordinary exceptions still fail closed. No shipped answer/admission/SQLite dependency changed.

Added `test_post_secret_profile_callback_revocation_denies_restored_dispatch`: the callback first passes before fake secret retrieval, then revokes checkpoint authority during the exact post-secret profile observation while returning stale `True`. The actual restored round returns `forbidden`, with no added transport dispatch or evidence read. Its settled call count, reported measurements/subtotals and tool bytes remain exactly those of the receipt. The existing round reserves budget before secret retrieval; that conservative input/output reservation and resulting charges remain accounted for, as required by the shipped behavior, rather than being refunded. Consumption remains committed, and re-enabling authority cannot reuse the checkpoint. One fake secret lookup occurs at that boundary; no real credential is accessed.

Affected focused module rerun: **12 tests, 0.907 seconds, OK**, exit 0, using the identical command and offline bounds above. No broader suite was run. Only the same three owned files changed; the corrected source/test/proof hashes are reported to Main separately.

The test reopens the persisted file in the same process; it does not launch a second process or prove OS clock continuity. A genuine second-runtime comparison still requires an independently reviewed host/boot monotonic clock-domain verifier, durable independent admitted-read provenance tied to the actual verified reader, and a separately injected trusted server profile/context resolver. None exists implicitly in this module. The production resolver's empty citation range policy is unchanged.

The SQLite ledger proves bounded settled storage and once-only head consumption, not atomic provider dispatch/charge settlement. A crash after dispatch but before recording a settled checkpoint remains unknown; a crash after consume but before completing the next round spends the checkpoint. Neither is automatically resumed. If actual comparison requires those windows, Main must authorize a narrow app-owned dispatch/settlement ledger port with explicit unresolved state; a receipt DTO or framework checkpoint cannot substitute for that ledger. No frozen/shared source extension has been made.

The 4096-character shipped wire-object parser also limits reconstructed individual range-result messages in this narrow Lab-17 bridge; this is not a claim to cover every maximum-size production evidence read. Actual LangGraph installation/graph execution, process-boundary persistence equivalence, production adoption, endpoint/schema changes and rollback/physical cleanup proofs remain open for Main. All three owned files freeze at this handoff; hashes are reported separately to avoid a self-referential proof hash.
