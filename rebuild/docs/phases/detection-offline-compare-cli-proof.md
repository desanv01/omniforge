# Supplied offline comparison command — OF-P08-OFFLINE-COMPARE-CLI-A

1 December 2026. Implemented and frozen for independent review/Main delivery.
The local operator command compares explicit supplied observations. It performs
no rule execution, input acquisition, database access or service invocation.

From the rebuild root, pipe exactly one UTF-8 JSON document and close stdin:

```text
python -B infra/detection/compare.py < synthetic-comparison.json
```

The filename above is shell redirection, not a path accepted or opened by the
command. On shells without input redirection, pipe a UTF-8 byte-producing command
into the same entry point. There are no positional options or input-path arguments.
Direct script invocation resolves its own code root and works independently of
the working directory. Original payloads are not echoed to stdout or error output.

## Closed version-1 input

```json
{
  "schema_version": 1,
  "dataset": {
    "version": "synthetic-dataset-1",
    "split": "held_out",
    "events": [{"event_id": "event-1", "fields": {"message": "synthetic"}}],
    "labels": [{"event_id": "event-1", "value": "positive"}]
  },
  "scope": {
    "mapping_version": "mapping-1",
    "evaluator_version": "supplied-v1",
    "backend_version": "synthetic-v1"
  },
  "baseline": {
    "rule_version": "rule-1",
    "observations": [{"event_id": "event-1", "matched": false, "supported": true, "complete": true}]
  },
  "candidate": {
    "rule_version": "rule-2",
    "observations": [{"event_id": "event-1", "matched": true, "supported": true, "complete": true}]
  }
}
```

All shown envelope, dataset, scope, side, event, label and observation keys are
required; unknown keys reject. The feature `fields` object remains the accepted
JSON feature contract, not an arbitrary request extension. Arrays may be empty;
omitted labels remain unknown and omitted observations remain incomplete. Labels
use positive/negative/unknown. matched uses boolean or null; supported and complete
are strict booleans. schema_version must be integer1, never boolean or string.
One shared dataset/scope structurally pins both sides. Per-side dataset/scope
overrides reject rather than being ignored; separate rule versions are permitted.

The command accepts at most4MiB raw input, reading chunks at most64KiB and consuming
at most limit+1 bytes before refusing excess input. JSON nesting is limited to24
before parsing, with quoted/escaped brackets handled as strings. Duplicate keys
reject at every object level, including nested features. Invalid UTF-8, BOM,
truncated/concatenated documents and NaN/Infinity reject. The accepted metric layer
further enforces1000 events/labels/observations,2MiB canonical feature bytes,
feature nesting, finite numbers, identities, supervision separation and duplicate/
foreign observation IDs. No partial result is returned on an input failure.

The byte cap is not a wall-clock deadline on an open pipe. Operators must close
stdin; upstream acquisition, process supervision and durable stream limits are
separate. Data already allocated by an upstream producer is outside this cap.

## Output and failures

Success emits one deterministic ASCII-compatible JSON line (valid UTF-8) with
schema_version1 and kind offline_supplied_comparison. Each baseline/candidate
identity includes the original metrics identity/digest, mapping/evaluator/backend
scope, observation fingerprint and cache key. The ordered comparison cache key
and metric/coverage differences are included. Each difference retains baseline,
candidate and candidate-minus-baseline delta. If either operand is unmeasurable,
delta remains null. Coverage retains independent unknown, unsupported, incomplete
and missing counts; these can overlap and are not negatives.

population reports same_evaluable_population and common_evaluable_count. The fixed
semantics text describes deltas as descriptive and explicitly denies controlled
improvement when populations differ. Equal empty populations do not imply useful
coverage: totals and null denominators remain visible. No automatic promotion,
rule verdict, field payload, labels, event-ID list or original JSON is emitted.
The output does include validated caller-declared version strings; operators must
not put secrets into identity metadata. Validation is not authentication or semantic
secret detection. Cache reuse and comparison semantics are the accepted wrapper's,
unchanged. No cache storage/service is introduced.

Exit0 means a complete derived result was emitted. Contract refusal exits2 with
empty stdout and exactly `offline_compare_invalid_input` plus newline on stderr.
Stream I/O failure exits74 with fixed `offline_compare_io_failure` plus newline.
Input exceptions and their tracebacks are not displayed. Validation and complete
JSON serialization precede the first success write. A physical pipe/output failure
can still truncate output after writing begins; exit status and valid complete JSON
are required by consumers before treating output as a result.

## Actual focused proof

One focused synthetic module was executed using the existing CPython3.11.15:

```text
python -B -X faulthandler -m unittest discover -s tests/contracts/detection -p test_compare_cli.py -v
```

Actual workspace invocation used its full sibling test directory; **9tests PASS
in0.982s, exit0**, no skips/failures/retries/installs or accepted-suite repeats.
The suite invokes the actual script twice through subprocess stdin/stdout pipes
for valid and malformed input, with10s safety timeouts. Other cases invoke the
same main with isolated binary streams and synthetic fixtures.

Assertions cover both selected rule identities and aggregate deltas; partial/
unknown/null/empty coverage; duplicate keys at envelope/observation/feature levels;
extra/missing/wrong-shaped fields and scope/dataset overrides; foreign/duplicate
IDs and supervision fields; deterministic reordering and changed-observation keys;
strict UTF-8 and split multibyte reads; valid supplementary version characters;
4MiB+1 read enforcement, depth and count bounds; quoted brackets; input-path refusal
and safe stream errors. Sensitive synthetic markers are absent from success field
content and malformed-input failure output. No real backend is called.

Only infra/detection/compare.py, test_compare_cli.py and this proof were created.
Accepted comparison/metrics/event provenance and shared dependencies remain
unchanged. No input acquisition, rules, DB/network, services, installs, Git or hosted
execution occurred. Durable ingestion, actual native rule/evaluator results, trusted
dataset provenance and product UI remain separate releases. Main owns review and
required delivery/CI gates; this result alone is not Phase8 acceptance.

## V2 closed-output-pipe correction

Independent review identified an executable-only failure missing from the v1
proof: after stdout flush fails on an already closed pipe, buffered result bytes
could be flushed again during interpreter shutdown. That added a diagnostic and
changed the intended exit74 to120. Main preserved the original three-file freeze;
the original nine-test result above did not cover physical pipe closure.

The executable now passes a small descriptor-backed writer to the unchanged
reusable main interface. It uses direct os.write with a write-all loop and no
buffered flush. sys.stdout's Python buffer never receives failed result bytes,
so normal interpreter shutdown cannot repeat the failed result write. A short
write is completed or a fixed I/O failure is returned; there is no forced process
exit, swallowed validation error or result-format change. Caller-injected streams
and their existing behavior remain unchanged.

The new regression launches the actual command with stdin/stdout/stderr pipes,
closes the sole stdout reader before providing valid synthetic input, then asserts
actual exit74 and exactly the fixed stderr line. It has a10s deadline and exact
child kill/join settlement on test failure; no sleep, skipped case or output-size
assumption. The original actual success and malformed-input subprocess cases
remain. No consumer can treat a physically truncated output as a complete result;
the previously documented I/O limitation still applies.

Exactly one changed focused test-module run: **10tests PASS in1.838s, exit0**,
including actual closed-pipe exit74 with no extra shutdown diagnostic. Existing
CPython3.11.15, -B -X faulthandler, same test_compare_cli.py discovery command and
synthetic fixtures only. No retries, shared-source/dependency/runtime service,
Git or unrelated changes. The same three paths are frozen as v2 for delta review
and Main delivery; wider Phase8 gates remain unchanged.
