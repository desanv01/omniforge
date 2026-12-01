# Offline supplied marker coverage — OF-P09-SUPPLIED-MARKER-COVERAGE-A

1 December 2026. Implemented/frozen for independent review/Main delivery. This
offline ingestion-completeness fallback reports selected synthetic-fixture
observations only. It generates no marker, probe, target traffic or live query.

Pipe one bounded UTF-8 JSON document to the command from the rebuild root:

```text
python -B infra/detection/marker_coverage.py < synthetic-marker-request.json
```

Shell redirection supplies bytes; there is no input-path argument or path open.
Closed input shape (replace the illustrative batch string with escaped NDJSON
records in the shipped import format):

```json
{
  "schema_version": 1,
  "source_id": "synthetic-source",
  "mapping_version": "mapping-1",
  "window": {"start": "2026-12-01T06:00:00Z", "end": "2026-12-01T06:01:00Z"},
  "expected_marker_ids": ["marker-1"],
  "batch_ndjson": "ONE_EXISTING_IMPORT_WIRE_RECORD\n"
}
```

All shown keys are required; extras, duplicates, wrong exact types, schema other
than integer1, invalid UTF-8/BOM/nonfinite JSON and excessive nesting refuse. Source,
mapping and marker IDs use the shipped bounded scalar identity validation. Up to
1000 unique expected IDs are allowed, including an explicitly empty fixture.
Window endpoints reuse the shipped timestamp policy, require explicit supported
offsets and start<=end, and normalize to UTC. The comparison window is closed at
both ends. Unknown `-00:00`, naive or malformed endpoints refuse the request.

The supplied batch is admitted exclusively by import_events.batch and original
event provenance. There is no second event parser, payload search or marker-text
interpretation. A marker ID means an event_id in that admitted wire format. Only
an admitted receipt for the declared source/event pair and mapping with supported
source event timestamp inside the window is observed. Foreign-source receipts
cannot substitute for the expected source. Context and versions are supplied
declarations, not authenticated evidence of collection or source identity.

## Fixed observation distinctions

Each expected ID has observed or unresolved disposition plus a fixed reason:
observed_in_window, observed_delayed_ingest, missing_supplied_marker, wrong_source,
wrong_mapping, source_time_unknown, outside_window, batch_evidence_unresolved,
ambiguous_receipts or batch_refused. Only validated receipt identities and normalized
event/ingest times are included when applicable; unavailable operands remain null.

Ingest time is retained separately from source event time. Event time null stays
unknown; ingest time never fills it. A source event inside the window with ingest
after the window end is observed_delayed_ingest and counted separately. This means
only that the supplied fixture was eventually seen in the supplied batch; it does
not prove ingestion timeliness or source completeness. Clock skew is not repaired.

Within-batch exact duplicates produce one admitted receipt and preserve the import
duplicate count. Conflicting groups select no winner and produce no admitted
receipt. The importer does not expose verified identities for malformed/conflicting
records, so an expected ID lacking a receipt under such coverage is conservatively
batch_evidence_unresolved; no raw partial identity is inferred to pinpoint the gap.
Batch-level refusal has admission=refused and null record/count metadata, never
fabricated zero counts. Actual classified malformed/conflict counts are preserved.

Counts explicitly report expected, observed, unresolved and delayed ingest. The
selected_fixture_coverage ratio is observed/expected, or null for no expected IDs.
selected_fixture_complete requires a nonempty expected set, all observed and no
refused/malformed/conflicted batch coverage. A valid observed receipt can coexist
with unrelated malformed records: coverage may be1 while complete remains false
and has_unresolved true. No-expected fixtures also keep complete false/unresolved
true. Unknown records are not silently converted into negatives.

Every result explicitly states source_completeness=unverified,
alert_verdict=not_evaluated and negative_verdict=not_established, even when the
selected fixture coverage is1. Missing markers, window mismatch or partial evidence
cannot establish a defensive negative, actual alert or complete view of a real
source. This is not a rule/evaluator result, freshness or durable ingestion proof.

## Bounds, output and failures

Version1 supplied_marker_coverage JSON contains only validated source/mapping/
expected IDs, bounded window/timestamp metadata, derived receipt identities,
batch/observation counts and fixed reasons/nonclaims. It emits no original bytes,
base64, payload, NDJSON, unvalidated IDs or raw diagnostics. Validated IDs are caller
metadata; operators must not embed secrets in them. There is no semantic secret
detector or authority grant at this passive offline boundary.

Limits:20MiB raw request,1MiB staged result,1000expected IDs, nesting4,64KiB read
chunks and at most total input cap+1 consumed bytes before refusal. The unchanged
importer adds8MiB batch,3MiB record,1000records,2MiB original-byte and12MiB import
result bounds. A request/result bound refuses before any success output. Open
producer pipes have no wall-clock deadline here and must reach EOF externally.

Exit0 means a complete coverage report, possibly unresolved; consumers must inspect
its nonclaims, counts and reasons. Invalid request exits2 with empty stdout and
exact fixed supplied_marker_coverage_invalid_input plus newline on stderr. Stream
failure exits74 with supplied_marker_coverage_io_failure plus newline when stderr
is writable. Both executable streams use the shipped descriptor-backed write-all
adapter; guarded diagnostic write/flush prevents closed-stderr shutdown tracebacks.
Physical output failure can truncate bytes; consumers require complete JSON and
successful status before accepting the report.

## Actual focused synthetic evidence

One existing CPython3.11.15 focused module:

```text
python -B -X faulthandler -m unittest discover -s tests/contracts/detection -p test_marker_coverage.py -v
```

Actual workspace invocation used the full sibling directory. **8tests PASS
in2.648s, exit0**, no skips/failures/retries/installs or unchanged-suite repeats.
Real subprocesses verify binary CLI output and already closed stdout/stderr readers
with actual74/fixed output,10s deadlines and failure child settlement. Other cases
use the same main over isolated supplied binary streams. All marker observations,
IDs, payload bytes and times are synthetic in-memory fixtures.

Tests cover complete selected fixture and mandatory nonclaims; inclusive start/end;
delayed ingest versus missing; empty/refused batch/no expected fixture; wrong source/
mapping; missing/out-of-window source time; conflict/malformed/duplicate counts;
observed receipts with unrelated partial batch coverage; closed shapes/duplicate
keys/window/type/expected-ID bounds; deterministic ordering; bounded input and
staged result refusal. Original and synthetic sensitive markers are asserted absent
from result diagnostics/content. Result-cap refusal uses a smaller injected cap.

Only marker_coverage.py, test_marker_coverage.py and this proof were authored.
Import/provenance/replay/shared source remains read-only. No real source, probe/
marker generation, live target/query/rule, credentials, network, store/DB, service,
install, Git or hosted action occurred. Main owns independent review/integration/
required CI. Live-source completeness, actual alerts and wider Phase9 acceptance
remain separate later gates.

## V2 injectable output settlement correction

Independent review found that v1's executable descriptor adapter wrote all bytes,
but reusable main silently accepted a short injected stdout write and did not
map closed-buffered-stream ValueError to IO74. Main preserved the exact v1 files;
the initial eight-test result above covered executable pipes, not these injected
stream edge cases.

The reusable output path now uses a strict write-all-and-flush helper with the
same policy as the shipped backup verifier. It is kept local to avoid importing
backup-manifest dependencies into detection admission. Each write must return an
exact integer in1..remaining-length; zero/None/negative/boolean/excess progress
refuses. Successful short writes continue until complete, followed by flush.
OSError or ValueError maps to the existing fixed IO74. Diagnostic writes use the
same helper and guard, completing short diagnostics or returning74 if unavailable.
The actual executable's descriptor path and all coverage logic remain unchanged.

The new focused regression verifies exact output after repeated seven-byte writes,
each invalid progress form, partial bytes followed by zero progress (74, never
success), an already closed BytesIO stdout, short diagnostic completion and closed
diagnostic refusal. Existing real valid/closed-stdout/closed-stderr subprocess
tests remain. Physical I/O may still expose a prefix before failure, as documented;
consumers must require status0 and complete JSON.

Exactly one changed focused module run with the same installed interpreter/command:
**9tests PASS in2.376s, exit0**, no skips/failures/retries or unrelated suite. Same
three source/test/proof files frozen as v2 for independent review/Main delivery.
Original source-completeness/alert/negative nonclaims and all no-live/no-install/
no-service/no-Git boundaries remain in force.
