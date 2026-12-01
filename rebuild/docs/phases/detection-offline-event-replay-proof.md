# Offline cross-batch event replay report — OF-P08-OFFLINE-EVENT-REPLAY-A

1 December 2026. Implemented/frozen for independent review/Main delivery. This
local command compares supplied synthetic-compatible NDJSON batches through the
shipped import admission and provenance identity. No durable replay state exists.

Pipe one bounded UTF-8 JSON request to the entry point from the rebuild root:

```text
python -B infra/detection/replay_events.py < synthetic-replay-request.json
```

The shell supplies bytes; the command accepts no file path or positional options.
Its closed input shape is:

```json
{
  "schema_version": 1,
  "baseline": {"label": "baseline", "ndjson": "ONE_EXISTING_IMPORT_WIRE_RECORD\n"},
  "candidate": {"label": "candidate", "ndjson": "ONE_EXISTING_IMPORT_WIRE_RECORD\n"}
}
```

Replace each illustrative ndjson string with JSON-escaped lines in the shipped
offline event import wire format: schema_version, source_id, event_id,
mapping_version, event_timestamp, ingest_timestamp and strict original_base64.
No new event parser is defined here. The shipped import_events.batch constructs
and validates all candidate receipts; only its admitted source/event keys and
derived provenance metadata participate. Each side requires exactly label/ndjson;
labels are distinct1..80-character scalar strings without padding/controls.
schema_version must be integer1. Extra/missing keys, duplicate JSON keys, invalid
UTF-8, wrong types, BOM, nonfinite constants or excessive nesting refuse the request.

## Derived dispositions and uncertainty

Verified import receipts are keyed by `(source_id, event_id)` only. Sorted union
keys produce one report entry each, without arbitrary selection of a conflicting
input record or inferred winner:

- Both admitted receipts and equal shipped provenance identity: exact_replay.
- Both admitted receipts and unequal identity: differing. Content/mapping/source-
  time/ingest-time equality flags show which verified metadata components differ.
- Candidate-only receipt and fully classified baseline with zero malformed or
  conflict records: new relative to that supplied baseline, not globally new.
- Missing verified counterpart otherwise: unresolved. A baseline-only receipt is
  unresolved, never inferred deletion, exact replay or failed replay.

Changed ingest timestamp or its lexeme changes the shipped identity and therefore
is differing even when original bytes and other metadata match. Equality is a
comparison of supplied validated receipts, not authentication of source events.
The result does not prove execution, collection completeness or stored replay.

Each side preserves its import record_count and accepted/exact_duplicate/conflict/
malformed counts. Within-batch conflicts produce no admitted receipt, retaining the
importer's no-winner policy. A batch-level refusal is explicitly admission=refused,
counts/record_count=null and unresolved_coverage=true; raw parser errors/input are
never copied. An all-malformed classified batch keeps its actual malformed count.
Invalid or conflicting records have no verified identity, so no per-key identity
is fabricated from them. Therefore entry counts alone are not total source coverage.

has_unresolved is true for any refused/malformed/conflicted batch coverage or
unresolved entry. A verifiable receipt pair may still be exact_replay while unrelated
coverage is unresolved; the summary flag remains true. Candidate-only entries are
never called new when the baseline has any unresolved coverage. Two refused batches
can have zero entries and has_unresolved=true; zero unresolved entries does not
mean complete evidence. No raw invalid identity is trusted to fill that gap.

## Output, bounds and pipe behavior

Version1 offline_event_replay_report contains bounded batch labels/summaries,
counts of new/exact_replay/differing/unresolved verified-key entries, has_unresolved,
and entries with validated source/event IDs, receipt identities, equality flags or
null operands and fixed reasons. It emits no original_base64, original bytes,
timestamps, event payload, mapping text, NDJSON or raw diagnostics. Validated labels
and source/event IDs are still caller metadata, not a secret-detection boundary;
operators must not embed secrets in identifiers.

Results are deterministic for equivalent admitted receipt sets and batch counts,
regardless of input record order. The importer remains responsible for duplicate
and conflict admission. No existing module or identity/cache semantics changed.
Original byte fields are discarded from the local admitted-result view and never
included in the summary. No files, storage or replay database are read/written.

Limits:20MiB total request,4MiB serialized result, request nesting4 and64KiB read
chunks. Read refusal consumes at most total limit+1 bytes. The unchanged importer
adds8MiB per batch,3MiB per record,1000records,2MiB original bytes and12MiB staged
import-result caps. At most2000 verified-key entries can be reported; result cap
may refuse unusually large valid metadata before writing any result. Bounds cover
materialized/staged memory, not upstream allocations or an unclosed pipe's wait.

Exit0 is a complete derived report, possibly explicitly unresolved. Invalid closed
request/global result bound exits2 with empty stdout and exactly
`offline_event_replay_invalid_input` plus newline on stderr. Stream failure exits74
with exactly `offline_event_replay_io_failure` plus newline. The executable reuses
the shipped direct descriptor write-all adapter, keeping failed stdout bytes out
of Python's shutdown buffer. A physical output failure can truncate bytes, so
consumers require complete JSON and successful status before using a report.

## Actual focused evidence

One existing pinned CPython3.11.15 synthetic suite:

```text
python -B -X faulthandler -m unittest discover -s tests/contracts/detection -p test_replay_events.py -v
```

Actual workspace invocation used the full sibling directory. **8tests PASS
in1.518s, exit0**, no skips/failures/retries/installs or accepted-suite repeats.
Real subprocess checks cover valid new/exact replay output and an already closed
stdout reader returning exact74/fixed stderr, with10s deadlines and failure child
settlement. Other cases call the same main over isolated in-memory binary streams.

Fixtures cover changed ingest/mapping/content/source-time identity, import duplicate/
conflict/malformed summaries, no new claim from refused or incomplete baseline,
two refused batches with null counts, baseline-only unresolved, verified pair with
unrelated incomplete coverage, closed request/types/duplicates/UTF-8 errors, canonical
ordering, bounded reader and staged result-cap refusal. Synthetic payload/secret
markers and original base64 are asserted absent from report/error output. The
result-bound refusal uses an injected smaller limit to exercise the same branch.

Only replay_events.py, test_replay_events.py and this proof were authored. Shipped
import/provenance/comparison modules remain read-only. No live source, target,
storage/DB, real data, credentials, network/services, installs, Git/hosting or shared
edit occurred. Main owns review, integration and required CI. Durable replay,
trusted collection, live profiles and full Phase8 acceptance remain separate gates.

## V2 stderr settlement correction

Independent review identified that v1 left executable stderr buffered and diagnostic
write/flush failures unguarded. An already closed diagnostic reader could therefore
cause a traceback or interpreter-shutdown status change rather than the promised
I/O refusal. Main preserved all three exact v1 files; the earlier eight-test receipt
did not establish closed-stderr behavior and remains historical evidence.

The executable now gives stderr the same shipped descriptor-backed write-all
adapter as stdout. A small diagnostic helper explicitly writes and flushes the
fixed intended message, returning74 when either operation raises OSError or
ValueError. No failed diagnostic bytes enter Python's standard-stream shutdown
buffers. On a writable diagnostic stream the original fixed message and intended
status remain unchanged. Reusable injected binary streams remain supported.

The new actual subprocess regression closes the sole stderr reader before sending
malformed synthetic input, then verifies actual exit74, empty stdout and no stderr
result stream. It uses a10s deadline and exact child settlement on failure. Injected
diagnostic writers separately fail during write or flush; both settle74 with empty
stdout, without exposing their synthetic unsafe error strings. No record/replay
admission, counts, identities, bounds or result semantics changed.

Exactly one changed focused suite with the same installed interpreter and discovery
command: **9tests PASS in3.677s, exit0**, no skips/failures/retries or unrelated suite.
Original valid/closed-stdout subprocess and all replay coverage tests remain. Same
three source/test/proof paths frozen as v2 for delta review/Main delivery. No shared
source, service, network, real data, installation, Git or hosted operation occurred.
