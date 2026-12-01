# Offline auth correlation benchmark

The pure `benchmark` entry connects the published fixed auth-failure evaluator's
actual `report` function to the published `metrics.evaluate` implementation.
Each `Scenario` is one whole supplied window, not one login. Caller-provided
stable scenario IDs must be distinct across tuning and held-out splits. Labels
are separate `metrics.Label` tuples; absent and explicit unknown labels remain
unknown. Both datasets, labels, split overlap and aggregate bounds are admitted
before any evaluator call. No label or split is passed to the evaluator: it
receives the exact original immutable bytes object.

The report schema is `omniforge.auth-correlation-benchmark.v1`. A fully admitted
explicitly complete window with no unresolved evidence contributes a positive
for `matched` or a benchmark-only negative for
`not_observed_in_supplied_batch`. Every unresolved report remains incomplete and
unsupported for metrics, including a partial report with a qualifying witness.
Malformed evaluator input is a fixed refused row. Exclusion counts may overlap,
as defined by the published metrics. Unknown labels never enter the confusion
matrix. Precision, recall and FPR remain the published calculations, including
undefined-denominator semantics; this adapter does not duplicate them.

Frozen result rows contain only scenario ID, exact raw SHA-256 and byte length,
exact evaluator receipt SHA-256 (absent on refusal), and a fixed disposition.
Whole evaluator receipts and login content are omitted. Dataset fingerprints
bind raw input digests, labels, version and split through the published metrics;
the deterministic benchmark digest additionally binds receipt digests and all
result metadata. Sorting scenario rows and published dataset canonicalization
make caller tuple ordering irrelevant. IDs/version use at most 100 ASCII token
characters; control characters, Unicode aliases and non-token IDs are refused.

Combined bounds are 64 scenarios, 1 MiB per scenario and 8 MiB total original
bytes, with no unbounded iterator admission. Output is immutable metadata bounded
by the scenario count; evaluator processing retains its existing finite limits.
This is a supplied synthetic benchmark, not evidence of real-world absence,
source completeness, live alerts, general rule execution or real authentication.
No acquisition, target interaction, external process/system runtime, network,
database, installation, shared source change or Git operation is involved.

## Focused synthetic verification

The focused module uses the actual evaluator and hand-built normalized fixture
bytes to exercise scenario-level TP/FP/TN/FN, published rates, unknown labels,
incomplete witnesses, malformed rows and outright refusals; it checks exact
input/receipt hashes, label isolation, deterministic ordering, immutable output,
content omission and pre-evaluation bounds/split/supervision refusals. A narrow
spy wraps the actual evaluator only to observe exact byte-object identity.
Execution result and final file hashes are frozen after the single module run.

On 1 December 2026 the single focused run passed **5 tests in 0.051 seconds**,
exit 0. Command: `python -B -m unittest discover -s tests/contracts/detection
-p test_auth_correlation_benchmark.py -v`, using the already installed Python
environment with UTF-8 mode. No other module or external runtime was executed.
Exact final three-file SHA-256 hashes are returned to Main separately to avoid
a self-referential proof hash. Acceptance and integration remain Main's gates.

## Exact raw split independence correction

Independent review found that distinct stable IDs could carry identical raw
window bytes across splits. Before any evaluator call, the adapter now rejects
intersection of the admitted tuning and held-out input SHA-256 sets. Within-split
raw repeats remain valid distinct scenario records. This establishes exact raw
input separation only: callers remain responsible for equivalent JSON recodings,
overlapping underlying events, related subjects/windows and other semantic data
leakage. Distinct digests do not prove statistical independence.

Scenario and label primitive fields are captured under a missing-field guard,
validated, and reconstructed as admitted immutable objects before later use.
Exact uninitialized or partially initialized Scenario/Label instances therefore
receive the existing fixed `benchmark_invalid_input` refusal without leaking an
AttributeError. Regression coverage checks distinct-ID raw overlap and zero
evaluator calls, preserves within-split repeats, and exercises both wholly and
partially uninitialized objects. Original verification chronology above remains
preserved. One changed focused module run follows.

Changed focused verification on 1 December 2026: **7 tests passed in 0.071
seconds**, exit 0, using the same installed Python, UTF-8 mode and focused
unittest command recorded above. No other module or external runtime executed.
The revised three-file hashes are reported to Main separately.
