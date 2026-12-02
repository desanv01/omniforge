# Supplied investigation candidate acceptance proof

Assignment: OF-E7-SUPPLIED-INVESTIGATION-CANDIDATE-ACCEPTANCE-A. Date: 2 December 2026.

This pure receipt-only contract compares an incumbent and candidate against an independent declared plan. It never runs an evaluator, judge, optimization/search, model/provider, scanner or deployment. Inputs contain only SHA-256 identities, independently supplied binary/unknown expectations, bounded numeric observed metadata and fixed outcome/cancellation enums. Raw prompts, source/evidence bodies, queries, responses and explanations are not accepted or returned.

## Independent plan and exact split scope

`declare_acceptance_plan(policy, *, tuning, held_out, labels)` re-admits exact closed records, then returns a normalized frozen plan. Each CaseQueryReceipt contains case and query receipt digests; its pair identity is domain-separated over both. Every declared receipt has exactly one independent positive/negative/unknown Label keyed by pair identity. Missing, duplicate or foreign labels refuse rather than silently omitting uncertain supervision. At least one tuning and held-out pair are required, with at most 128 aggregate pairs.

Both exact pair identities and case/query identities must be disjoint across splits. Shared case identity with a different query or shared query identity with a different case is refused. Duplicate pair identity anywhere is refused. Within a split, one case may have independent queries; counts therefore refer to declared case/query pairs, not distinct cases or all possible queries. This establishes exact declared-identity disjointness only: it does not detect semantic duplicates, relabeled content or contamination hidden behind different supplied hashes.

The independently supplied policy declares integer minimum quality and maximum quality regression in parts per million (0 through 1,000,000), candidate elapsed-millisecond/token/cost-microunit ceilings (positive, at most 10^12), and minimum held-out pair count (1 through 128). The plan identity binds the entire normalized policy, both splits and every independent label. `compare_candidate(plan, *, expected_plan_sha256, incumbent, candidate, rollback)` reconstructs the plan and requires the externally pinned expected digest. Candidate/variant input schemas have no labels, thresholds, policy-passed flag or supervision fields. Policy/label changes cannot match the original pinned context.

The expected digest must come from a trusted outer caller independently of the candidate. This contract structurally separates and binds those inputs; it cannot attest who authored a plan or prevent an untrusted caller from inventing a new plan and its matching digest. Policy provenance therefore remains externally_pinned_declaration_not_attested, authority always unknown, and eligibility never certifies approval or deployment authority.

## Paired metadata and conservative decision

Each VariantObservations supplies one distinct variant digest and an exact ObservedOutcome tuple covering every declared pair once. Missing, duplicated, foreign or excess outcomes refuse the whole input. No variant can silently drop hard, unsupported, incomplete or unknown cases. Each outcome declares a binary-or-unknown match, quality PPM, elapsed milliseconds, tokens and cost microunits (each measurement may explicitly be None), completion/failure/cancelled/unknown outcome, and not_requested/settled/unresolved/unknown cancellation. Supported and complete are exact booleans. Numeric values are exact bounded integers, never coerced booleans/floats. Measurements remain supplied observations, not enforced or independently verified resource/token/cost facts.

The shipped detection metrics Label and Observation primitives are genuinely reused for independent positive/negative/unknown labels and supported/complete/unknown binary observations. The shipped detection Dataset/Manifest require detection feature/event bodies and EventProvenance; those are not compatible with this receipt-only case/query scope and are not fabricated or bypassed. Additional graded quality, budgets and lifecycle metadata use the new closed records rather than claiming detection metrics establish investigative quality. No evidence DTO is misused as proof of a judge verdict.

Candidate failures/cancellations, unresolved cancellation, known independent-label disagreement, quality below the declared minimum, quality regression beyond policy or exceeded candidate budgets yield reject_on_supplied_metadata. Otherwise, unknown labels or measurements, unsupported/incomplete observations, unknown outcomes/cancellation, a noncompleted/unsettled incumbent, insufficient held-out count or unavailable rollback readiness yield inconclusive. Only a fully known nonrejected paired declaration with sufficient held-out pairs and declared rollback readiness yields eligible_on_supplied_metadata. Known rejection wins over uncertainty, while uncertainty is still explicitly counted and reported.

For each split, eligible + rejected + uncertain equals its full declared pair count. unknown_metadata_pairs independently counts uncertain metadata even on rejected pairs, preventing overlap from disappearing under a rejection. unknown_labels and sorted reason occurrences preserve explicit uncertainty/failure distinctions. Reason occurrences are nonexclusive; global plan/rollback conditions contribute one occurrence rather than pretending to be an event or run count. No omitted or zero-denominator case can create synthetic success.

RollbackReceipt must name the exact incumbent digest and an explicit restore-receipt digest; the restore receipt cannot name the candidate identity. Its readiness is True/False/None. True is reported only as declared_ready_not_verified and neither verifies a restore artifact nor performs rollback. Unknown/false readiness blocks eligibility. A real controller must separately prove actual rollback availability, authority, budget enforcement and deployment behavior.

## Portable output and admission safety

The immutable bounded report contains fixed decision/limitation strings, plan/policy/variant/observed-metadata/restore identities, split counts, reason counts and unknown-label count. It contains no individual case/query records, raw observations, labels or user-controlled free text. Normalized ordering yields deterministic canonical ASCII JSON with a 16 KiB ceiling. The observation digest covers all exact paired metadata, including unknowns; the plan digest binds the declared receipts and labels. Hashes attest only to supplied metadata identity, not truth or measurement provenance.

Every result always reports quality unknown_caller_metadata_not_certified, authority unknown and deployment not_authorized. The public refusal is one fixed CandidateAcceptanceError message/code, freshly raised outside dependency handlers without parser/callback context or cause. Frozen records are re-admitted rather than trusted merely by type. Imported Label metadata dictionaries must be exact, bounded and exact-string-keyed before lookup, rejecting colliding or callback-bearing metadata keys without invoking them.

## Executed focused evidence

One focused synthetic suite ran using the already installed scheduler Python environment, rebuild PYTHONPATH and bytecode disabled:

```text
python -B -m unittest discover -s omniforge-rebuild/tests/contracts/investigation -p test_candidate_acceptance.py -v
Ran 8 tests in 0.092s
OK
```

Eight tests cover conservative eligible declarations and immutable unknown-authority/quality output; pair/case/query split collisions; pinned policy/labels and refusal of a candidate envelope with supervision/passed fields; unknown labels and each incomplete/unknown observation field with exact missing/duplicate-pair refusal; known quality/regression/budget/failure/cancel/label rejection with uncertainty retained on rejected pairs; exact thresholds and incumbent rollback identity/readiness; deterministic order, exact 128-pair and encoded-report ceilings; and forged/uninitialized/wrong-type/context inputs plus a colliding Label key with zero equality callbacks. There were no failed attempts, corrections or reruns.

Only the three assigned new sibling files were written. No raw content, real case/query evaluation, evaluator/judge/optimization, search/provider/network/runtime/scanner operation, deployment, installation, WSL, Git or shared-file change occurred. All data was new synthetic declared metadata. Independent source review and further execution remain Main-owned; no quality certification or operational acceptance is claimed. Exact hashes are reported separately and no operation remains active.
