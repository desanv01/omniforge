# Prepared legacy detection/new metrics paired core

OF-P12-J5-PAIRED-OFFLINE-CORE-PREP, 2 December 2026. Source preparation and inert
Python verification only. No old executable was compiled, copied or run. No actual
old/new paired execution, whole journey or migration acceptance is claimed.

## Fixed sources and six invented inputs

The fixture pins these unchanged shipped source bytes:

| Source relative to repository | SHA-256 |
|---|---|
| closedloop/evaluate.go | 43da284c7fe7f8ffe41aeb345027f7bf253c75fe0b1d8700eda351677d1d59e6 |
| rebuild/packages/contracts/detection/metrics.py | de5382100892a821edff8561150b69174069f2a3c7089a399a32c882a0909457 |
| rebuild/packages/contracts/detection/comparison.py | 0833b640f4f319f7e173aa81e7cb963311b1e7ebf5f773c3ec2ae142a7c2c58d |

Six invented requests are generated locally with no input/config/data discovery:
fully evaluable TP/FP/TN/FN and changed candidate predictions; zero positive
prediction denominator; unknown attack and benign classes; reused cross-split ID;
reidentified same-feature cross-split content; and no supplied timing evidence.
Each population has at most four evaluation events, below the eight-event plan
cap, and the entire canonical request must fit 64 KiB. Tuning is nonempty and
separate except the two intentional overlap cases. Labels are explicit synthetic
attack/benign declarations. Rules use only old equals/contains scalar semantics.
No logs, targets, real users, providers, credentials or legacy files are inputs.

The Go wrapper imports the copied actual closedloop package and calls Evaluate;
it does not rewrite a matcher. Its input is bounded to limit+1, rejects extra
fields/trailing documents and enforces the exact six ordered names. This wrapper
is private fixed-controller input, not a general hostile JSON ingestion endpoint;
the controller supplies only the generated canonical request. Result JSON is capped
at 128 KiB. Old refusals emit no vendor error text. The wrapper source remains
uncompiled/unexecuted until Main explicitly releases an isolated runtime.

The wrapper is stored as non-Go template data at
`tests/integration/migration/paired_detection_legacy_main.go.txt`, exact SHA-256
`a468b820f1ab65f394915085e968b35c1094b266b0ce3427dfe05415e14f9beb`.
The later controller validates that pin and materializes identical bytes only as
`main.go` inside its explicit disposable module. No produced `.go` wrapper resides
in the repository package tree. Root `go build ./...` must continue unchanged;
the disposable-only `pairedsmoke/legacy` import is not a repository dependency.

## Exact interoperability and differences

Python maps actual old per-event Evidence explicitly into the shipped Observation
contract: match→True/complete, no_match→False/complete, unknown→None/incomplete.
Supported=True is limited to these old supported rules. Labels map attack→positive
and benign→negative. The same original feature/ID set builds the new Dataset.
New metrics.evaluate and comparison.compare execute; no independent new generic
rule evaluator is implemented. Hard-coded expected predictions and counts for
each common fixture are checked independently of the old output before new
metrics are accepted, preventing tautological pass-through of incorrect matching.
The frozen result names `new_predictions=mapped_from_actual_legacy_evidence` and
`independent_new_rule_execution=False`.

On evaluable cases common TP/FP/TN/FN, precision/recall/FPR and null denominators
must agree. Native old result hash, new comparison identity and shared fixture
hash are recorded separately; their different native schemas/hashes are not
declared equal. Unknown class counts map to new incomplete coverage exactly.

For the explicit unknown-classes fixture both sides retain TP1/FP1/TN0/FN0.
Old recall and FPR are null because each class has an unknown prediction; new
evaluable-subset recall/FPR are 1.0 with incomplete2/evaluated2/total4. The result
records both values as `documented_unknown_rate_difference`, never normalization
or equivalence. Old accuracy is null for this case; accuracy and MTTD have no
new Evaluation counterpart. All timing outputs must remain absent/null with zero
timed detections, not inferred from process duration.

Cross-split ID overlap must be refused by both actual old Evaluate and actual new
validate_splits. Reidentified same-feature content is refused by old Evaluate,
while the new stable-ID split gate admits it; this is retained explicitly as
`documented_content_overlap_difference`. No new manifest raw-byte hash is assumed
equivalent to old scalar-feature contentHash. No declaration of held-out origin,
production representativeness, semantic rule equivalence, native alert attribution
or deployment follows. Whole journey and cutover remain not_attested.

## Later copy-only controller and unresolved execution boundary

`prepare_and_run` requires explicit absolute legacy source/license paths, rebuild
root, an absent destination under an owned private POSIX scratch parent, existing
Go executable, and a trusted ExecutionOwner. There is no CLI, default data path,
engine, process launcher, subprocess fallback or automatic download. It verifies
source hashes, canonical paths/link refusal, imported new-contract origins, input
bound and private destination ownership before copying. Only selected evaluator,
new harness, minimal local module, license and source manifest enter that new
private packet. The original evaluator is unchanged. Original evaluator, new
contracts, copied evaluator and license are reverified after later execution.
Scratch files/build outputs are retained for their owner; no recursive cleanup.

The earlier private planning report mentioned MIT generically. Actual inspected
repository LICENSE is **GNU AGPL version 3**, SHA-256
`e0eedba615d5cd1b986afb6c5b3a4b1ae33713e7e9dc74d19daec5e3221f9d2e`.
The later private packet copies that exact license; this preparation does not
publish evaluator source or change upstream notices/licensing. The copy is an
unchanged legacy evaluator, not a new generic detector or upstream endorsement.

The selected environment disables toolchain/module downloads and workspace/env
discovery: GOTOOLCHAIN=local, GOPROXY=off, GOSUMDB=off, GOWORK=off, GOENV=off,
CGO_ENABLED=0, explicit private cache/temp/module paths and explicit tool directory.
The only planned operations are exact Go version check (go1.27.4 linux amd64/arm64),
build the local stdlib-only module, and run that built wrapper on generated stdin.
No installed toolchain availability is claimed by this source preparation.

**Specific unresolved lifecycle precondition:** an ordinary Popen wait, cancelled
Future or process-group kill does not prove every compiler/child descendant
physically settled. Consequently this controller has no local subprocess fallback.
Main must supply and release a trusted execution owner backed by an actual enforced
job/container/cgroup boundary and retained exact handles. Its run method receives
fixed argv/cwd/environment, at most 64-KiB stdin, 60-second operation deadline and
128-KiB combined output ceiling. It must bound streams while collecting, enforce
the deadline, observe/settle all descendants and retain unresolved handles even if
it raises or is interrupted. The controller accepts only exact ExecutionReceipt
with exit0, bounded bytes, descendants_settled=True and boundary=enforced_job;
leader_only/process_group_only receipts refuse. These flags are observations from
the trusted execution owner, not a cryptographic proof supplied by an untrusted
caller. A missing owner refuses before any copy or command.

Three operation deadlines imply at most 180 seconds of requested child windows,
plus copying/reconciliation and external settlement reserves; no global hard
wall-clock bound is claimed. On refused receipt/error the packet is retained and
no report is promoted to success. KeyboardInterrupt propagates so the external
owner must finish safe settlement; no controller claims it killed an arbitrary
thread or escaped descendant. Main's next runtime release must implement/identify
that enforcement owner and its own verification first. This is a concrete open
runtime dependency, not a hidden assumption that a process group suffices.

## Actual focused inert evidence

Existing pinned Python environment, sibling PYTHONPATH, bytecode disabled:

```text
python -B -m unittest discover -s omniforge-rebuild/tests/contracts/migration -p test_paired_detection_fixture.py -v
Ran 6 tests in 0.020s
OK
```

First and only invocation: six passed, no failures or repeated suite. Tests validate
the exact six fresh bounded fixtures, actual new metrics/comparison with explicitly
synthetic old-shaped stub outputs, expected unknown/split differences, tampered
prediction/count/bool/order/policy refusal, invalid/duplicate/oversized result
refusal, enforced-boundary/exit/output receipt admission and missing execution
owner refusal before source reads or mkdir. No Go executable/compiler or real
process was copied/run; no disposable execution packet was created. The inert
test receipt **does not** establish actual old Evaluate outputs or paired runtime.
After the passing run, a source-only addition reverified original new contracts
and license after future execution; no inert path changed or rerun.

Exactly the five assigned new files were created. Shared source, workflow,
dependencies, existing legacy/user data, credentials/config and canonical state
remain untouched. No DB/service/WSL/target/provider/network/install/Git operation
occurred. Main owns independent review, delivery, actual isolated execution and
independent result verification. P12.06 remains open beyond this bounded core.

## PR152 bounded repository-build correction

Main reported exact PR152 Backend failure at the original `.go` wrapper import:
root `go build -p 4 ./...` discovered `pairedsmoke/legacy` before the disposable
module existed. The wrapper was therefore renamed to `.go.txt` template data
without changing its bytes. Fixture constants now pin its relative template path,
exact hash and scratch `main.go` name; the controller validates and writes those
identical bytes inside the absent disposable destination only. No CI/build
requirement was removed, and no shared/systemd-owner source was changed.

One affected inert check passed in0.007s, exit0:
`python -B -m unittest tests.contracts.migration.test_paired_detection_fixture.PairedPreparationProof.test_go_wrapper_is_pinned_template_materialized_only_in_scratch -v`.
It verifies the old `.go` path is absent, template SHA is unchanged and actual
controller AST reads the pinned template and writes `harness` only to
`destination / SCRATCH_HARNESS`. No scratch was created or Go/compiler/WSL/runtime
executed; the unchanged six fixture checks were not rerun. Test inventory is now
seven, not a newly claimed seven-case aggregate. Main owns intended-head Backend
verification; the correction alone is not evidence that the root build passed.
