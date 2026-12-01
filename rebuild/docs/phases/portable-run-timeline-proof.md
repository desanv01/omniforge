# Supplied portable Run timeline — OF-P04-PORTABLE-RUN-TIMELINE-A

1 December 2026. Implemented and frozen for independent review/Main delivery.
This projection provides portable metadata for an explicitly supplied original
RunEvent sequence. It does not read a journal, run a worker or determine run state.

`project_timeline(run_id, events, after_sequence=..., has_more=...)` takes an exact
nonzero UUID, a materialized tuple of at most1000 original RunEvent DTO instances,
an explicit integer cursor0..2^63-1 and exact boolean has_more. No boolean/integer
coercion is accepted at this boundary. The shipped DTO and Literal vocabulary are
read-only imports. No package marker, API, scheduler or repository change occurs.

Every event must belong to the selected run and use the current integer schema1,
an admitted event type and a strict sequence1..2^63-1. Sequences must begin at
after_sequence+1 and advance by exactly1 in the supplied order. Wrong run, duplicate,
skipped, reversed, out-of-bound or malformed metadata produces a fixed TimelineError
and no partial timeline. Events are never sorted to hide continuity errors.
Explicitly incomplete starting windows use their actual cursor, not fabricated
missing events. Exact DTOs constructed with bypassed or missing metadata are
checked again; the projection does not assume Pydantic construction proves validity.

Run and supplied attempt UUIDs require real nonzero128bit integer values and are
reconstructed into canonical strings before retention, discarding caller UUID
metadata. None attempt_id remains None as allowed by the shipped type. This is
identity validation, not verification that an attempt exists or a lease was held.
The projection does not infer a missing attempt from a running/terminal label.

Each explicit timestamp must be an aware exact datetime. The output retains its
ISO representation with offset and normalized UTC ISO time, then retains neither
the caller datetime nor its tzinfo object. Naive/unrepresentable times reject with
a fixed error. RunEvent already contains datetime values, so this is not a claim
to preserve an original RFC3339 wire lexeme or named timezone. A clock moving
backward does not reorder the sequence or silently invalidate supplied evidence.
Chronology is the supplied journal occurrence order, not timestamp sorting.

## Portable immutable result and limits of authority

The frozen Timeline contains run_id, after_sequence, next_after, has_more, partial,
tuple entries, schema_version1 and authority supplied_metadata_only. Each frozen
entry has sequence, event_type, optional attempt_id, original/UTC timestamp strings,
terminal_looking_label and cleanup_label flags. Original event payload is never
accessed, validated, copied, serialized or hashed; changing payload alone cannot
change timeline identity. A hostile unreadable synthetic payload verifies this.
The projection is intentionally not a replacement for a full journal export.

partial is true for any nonzero starting cursor or has_more=True. A supplied
prefix claiming has_more=False and starting at0 yields partial=False; this means
only the caller's snapshot coverage claim, not independent DB completeness or
current run finality. An empty window is explicit and next_after remains the
supplied cursor. No implicit polling, total-event count or missing-tail inference.

Terminal-looking canceled/interrupted/succeeded/failed/uncertain names remain
labels from the supplied vocabulary, never authoritative state transitions. The
cleanup labels similarly remain names: cleanup_received does not establish
physical cleanup, durable completion, process exit or native resource settlement.
There is no run_state, cleanup_verified or inferred success field. Partiality
cannot be cleared by a terminal-looking final event. Attempt/source identities
are supplied, not authenticated grants or proof of execution.

canonical_json returns deterministic portable ASCII JSON with sorted keys and
preserved entry order. identity is SHA256 of those canonical bytes. Changes to
selected metadata or partiality change identity; raw payload changes do not.
This identity describes the projected snapshot only, not a stable run/event ID
or an integrity digest of payloads. The1000entry bound limits this materialized
metadata projection, not earlier caller allocations or acquisition work.

## Actual focused evidence

Existing CPython3.11.15 ran one synthetic module:

```text
python -B -X faulthandler -m unittest discover -s tests/contracts/investigation -p test_run_timeline.py -v
```

Actual workspace invocation used the full sibling test directory. Initial result:
**8tests PASS in0.007s, exit0**, no skips/failures. Source inspection then identified
the missing-field model_construct bypass edge: direct attribute access could have
escaped as AttributeError. Added a fixed invalid_event_metadata presence gate and
one assertion to the existing malformed-metadata case. Ran only that affected
case once: **1test PASS in0.001s, exit0**. No corrected aggregate rerun or new full
suite claim. No observed failed execution is hidden; both actual invocations passed.

Fixtures cover original sequence/vocabulary, attempts, explicit+08:00 to UTC
normalization, partial prefixes/windows and empty bounds, terminal/cleanup labels
without state, payload absence and mutation resistance, wrong run, duplicate/
skipped/reversed/cursor/type errors,2^63 limits, constructed malformed schema/UUID/
timestamp/missing metadata, clock skew without sorting and deterministic identity.
Only supplied synthetic DTOs were used. No real journal or payload was acquired.

Only run_timeline.py, test_run_timeline.py and this proof were authored. No DB,
network/service, live data, credential, provider, executor, install, Git or hosted
operation occurred. Main owns review, integration and required delivery/CI gates.
Durable exports, authenticated journal completeness, run-state authority, resource
cleanup evidence and wider OF-P04 workflow acceptance remain separate releases.

## V2 fixed-offset timestamp correction

Independent review found that v1 resolved caller tzinfo separately while formatting
the original offset and converting to UTC. A supplied stateful timezone could
therefore produce two strings describing different instants. Main preserved all
three exact v1 files before correction; the original evidence above did not test
this behavior and remains historical.

Timestamp normalization now calls the supplied datetime's utcoffset once, then
replaces tzinfo with a trusted standard-library fixed-offset timezone built from
that validated offset. Both the displayed ISO form and UTC form are derived from
that same snapshot. Caller wall-clock fields remain preserved, and no caller
timezone object is retained. Malformed offsets, naive time and UTC overflow still
refuse with fixed invalid_timestamp. No timestamp authority or geographical-zone
claim is added.

The new synthetic changing-timezone case returns+08:00 on its first call and+09:00
on later calls. Projection asserts exactly one call, displays14:00+08:00 and06:00Z,
and independently parses both strings to verify equal instants. The same regression
also asserts fixed refusal of a UTC-underflow timestamp. Original occurrence order,
identity/cursor handling, partial snapshots, payload absence and non-attestation
remain unchanged.

Exactly one changed focused suite used the same existing interpreter and discovery
command: **9tests PASS in0.014s, exit0**, no skips/failures/retries or unrelated runs.
Only the same three sibling source/test/proof paths changed. V2 is frozen for delta
review/Main delivery; no DB, live data, service, dependency, Git or other operation.
