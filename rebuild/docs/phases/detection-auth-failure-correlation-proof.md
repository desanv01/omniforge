# Offline fixed authentication-failure correlation — OF-E9-OFFLINE-AUTH-FAILURE-CORRELATION-A

1 December 2026. Implemented/frozen for independent review/Main delivery. This
executes one fixed passive calculation over explicitly supplied synthetic normalized
login observations. It generates no authentication request, marker, action or probe.

Pipe one closed UTF-8 JSON document from the rebuild root:

```text
python -B infra/detection/auth_failure_correlation.py < synthetic-login-request.json
```

Input requires exactly schema_version integer1, source_id
`synthetic-auth-fixture-v1`, mapping_version `synthetic-login-normalized-v1`, window
with start/end timestamp strings, batch_complete strict boolean and batch_ndjson
string. No other source/mapping, rule text, command, path or parameters are accepted.
Endpoints reuse the shipped explicit-offset timestamp policy. The supported window
is closed and ordered, at most24hours and representable under its UTC bound.
The complete flag is a caller assertion, not a verified collection fact.

NDJSON admission is the shipped import_events.batch contract: exact original-byte
hashes, source/event identities and event/ingest timestamp provenance, duplicate
handling and conflict refusal remain unchanged. Original bodies must then be at
most4096bytes of strict UTF-8 JSON with exactly kind/outcome/subject_key:

```json
{"kind":"login","outcome":"failure","subject_key":"subject-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
```

kind must be login and outcome failure or success. Subject is a supplied pseudonymous
fixture key: literal subject- followed by64lowercase hex characters. No raw account,
credential, hostname or user-selected field mapping is admitted into rule output.
The shape is a pseudonym convention, not proof that a caller's digest was safely
derived. A missing/null subject remains subject_missing; unsupported subject/body/
kind/outcome/extra fields remain explicit unresolved counts. No body is executed.

## Fixed rule and original references

Rule `five-failed-logins-inclusive-60s-v1` uses only admitted failure events for the
same supplied subject and exact fixed source/mapping, with supported source event
time inside the declared fixture window. Ingest time never replaces unknown source
time and is not used to decide the rule. Out-of-window, wrong source/mapping and
unknown time stay unresolved rather than synthesized as valid negatives.

Events are sorted by normalized UTC time, then stable event ID/receipt identity.
A sliding window drops an event only when its distance from the current event is
strictly greater than60seconds. At least five therefore includes both endpoints.
For each subject, output one earliest qualifying five-event witness, not every
possible interval, a maximum cluster or a total attack count. Witness order is
deterministic; equal-time tie selection is explicit by event ID. At most200subjects
can qualify under the unchanged1000record import cap.

Each witness contains only subject key, normalized interval endpoints, failure_count
and original receipt identity/content SHA256 references. Raw event IDs are omitted
because general admitted IDs may contain account-like data. References bind
the original admitted provenance; this does not attest authenticity of source,
time, normalization or credentials. Successes are counted separately and never
inflate the failure threshold. Different subjects are never combined.

Exact equal imported events deduplicate once; repetitions cannot inflate the
threshold. Ambiguous/conflicting source/event identities produce no admitted
receipt, preserving the importer's no-winner refusal. Their explicit conflict
count makes the result unresolved. This is not a durable dedup/replay store.

## Unresolved evidence and nonclaims

The report retains each classified batch's accepted/exact_duplicate/conflict/
malformed counts, or null counts plus batch_refused when global admission fails.
Unresolved counts distinguish declared_incomplete, batch_refused, batch_malformed,
batch_conflict, wrong_source, wrong_mapping, source_time_unknown, outside_window,
subject_missing, unsupported_subject and unsupported_event. These are fixed reasons;
raw parser errors, bodies and rejected subject values are never emitted.

No qualifying witness and no unresolved data yields only
not_observed_in_supplied_batch. No witness with incomplete/unsupported evidence is
unresolved. An admitted positive witness may coexist with unrelated unknown data,
yielding matched_with_unresolved; otherwise it is matched. These are calculations
over supplied fixtures, not live detections or alerts. Every report states source
completeness unverified, actual alert not_established, negative verdict not_established
and actions none. No result grants authority or proves source ingestion completeness.

## Bounds and pipe behavior

Limits:20MiB raw request,1MiB staged output, JSON nesting4,4096bytes per normalized
body and the unchanged import bounds of8MiB batch/3MiBrecord/1000records/2MiBoriginal/
12MiB import result. Input is read in at most64KiB chunks with total cap+1 early
refusal. Subject grouping and fixed temporal calculation operate only over the
bounded admitted receipt set. No unlimited regex, rule DSL or external executor.
An upstream pipe must reach EOF; the byte limit is not a producer deadline.

Exit0 emits one deterministic version1 offline_auth_failure_correlation JSON
report after complete calculation/serialization. Invalid closed requests/bounds
exit2 with empty stdout and exactly auth_failure_correlation_invalid_input plus
newline. Stream failures exit74 with fixed auth_failure_correlation_io_failure on
writable stderr. Both executable streams reuse the shipped descriptor writer;
write-all/flush checks also cover injected streams and diagnostic failures.
Physical output may truncate on I/O failure, so consumers require complete JSON
and successful status before using a report. Valid pseudonymous fixture metadata
is output intentionally; semantic secret detection is not inferred from its syntax.

## Actual focused synthetic proof

One existing CPython3.11.15 suite:

```text
python -B -X faulthandler -m unittest discover -s tests/contracts/detection -p test_auth_failure_correlation.py -v
```

Actual workspace invocation used the full sibling test directory. **7tests PASS
in2.231s, exit0**, no skips/failures/retries/installs or unrelated suite. Actual
subprocess piping verifies the five-failure60second witness and exact original
receipt references. Closed stdout/stderr readers settle74 with fixed output,10s
deadlines and failure child settlement. Injected short writers complete exact JSON.

Other cases verify reversed input determinism, inclusive60s versus60.000001s, other
subjects/successes, repeated exact IDs counted once, conflicting IDs unresolved,
missing/pseudonym-invalid subjects, unsupported bodies, wrong source/mapping,
unknown/out-of-window source times, declared incomplete and malformed/refused batch
coverage, matching with explicit unresolved, closed schema/types, finite input and
staged result refusal. Cap branches use smaller injected limits where appropriate.
All records and normalized login bodies are supplied synthetic in-memory fixtures;
no real accounts, credential attempts, data acquisition or external rules are used.

Only auth_failure_correlation.py, test_auth_failure_correlation.py and this proof
were authored. Import/provenance/shared source remains read-only. No network,
live source, target action, DB/store, provider, service, install, Git or hosted
operation occurred. Main owns review/integration/CI. This is one offline E9.1–E9.3
calculation; selected live/native source/runtime acceptance remains a separate gate.

## V2 output identity and highest-year window correction

Independent review held v1 because raw admitted event IDs could be account-like
strings despite valid provenance, and adding one day to start overflowed for a
valid short highest-year window. The original seven-test receipt above remains
historical evidence and did not cover either edge. Main preserved the prior freeze.

Witness output now omits raw event_id entirely. Exact original receipt identities
and content hashes remain, preserving provenance binding without disclosing those
caller-controlled IDs. Event IDs remain internal stable ordering/identity inputs;
there is no normalization, replacement or change to admission/dedup semantics.
The new matched-five-event fixture uses account-like synthetic raw IDs and asserts
every value and event_id key absent from complete output, while exact original
receipt identity/hash references match the imported evidence.

Window validation checks end>=start and then end-start<=one day, avoiding start+day
overflow. A tight regression supplies five admitted failures at9999-12-31
23:59:40..44Z inside a19second UTC window ending23:59:59Z and verifies the match.
All original temporal threshold, scope, unresolved/nonclaim, size and pipe behavior
remains unchanged; this is not an expansion to live or native rule execution.

Exactly one revised focused module run with the same installed interpreter/command:
**9tests PASS in2.226s, exit0**, no skips/failures/retries or unrelated suite. Same
three source/test/proof paths frozen as v2 for independent review/Main delivery.
No shared/API, runtime, Git, installation, acquisition or other operation occurred.
