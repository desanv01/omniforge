# Supplied Windows event and log window reconciliation

The approved E9 endpoint/log source modules support passive supplied-evidence
comparison. A concrete shipped dependency exists: endpoint_event_evidence accepts
Windows Sysmon Process Create XML Event ID 1 version 5. This slice reuses that
public parser and log_window_observation.observe; it adds no XML/JSON parser and
performs no Windows query or capture. The only accepted log profile is shipped
normalized-event NDJSON with event-provenance-v1 source version and the exact
Sysmon mapping. Arbitrary Windows Event streams, native EVTX, other event versions
and semantic cross-source matching remain unsupported.

Caller supplies an explicit tuple of XML/source/event/ingest declarations and
an original-backed window receipt. Both are re-admitted. Source IDs must agree;
window, completion, time and normalization gates are inherited. Hashed exact
source/event IDs link records; process IDs/guids are not cross-source authority.
A link requires identical original XML content digest and normalized event time.
Changing or recoding XML creates a content conflict rather than guessed equality.
Ingest time can differ; each original receipt identity remains separate. Log late
ingest is retained distinctly from missing/outside/unknown events. XML timestamps
retain the shipped precision/normalization policy, not a stronger clock claim.

Missing endpoint/log records, XML refusal, time mismatch, outside-window evidence,
partial endpoint declaration and unresolved log windows keep the report unresolved.
Duplicate/conflicting endpoint IDs refuse the whole operation; no winner is
selected. Empty evidence remains unresolved even with declared complete batches.
Individual exact links may coexist with unresolved coverage. Missing means not
linked in supplied evidence only, not real loss, deletion or a negative alert.
Completion is caller-declared; source coverage is always unknown and alerts are
not established. There is no remediation or acquisition authenticity claim.

Output is bounded immutable metadata only: hashed stable ID, original/receipt
digests, per-side receipt identities, disposition, late-state, window-receipt
digest and a canonical supplied-XML manifest digest. Original XML, event names,
process data and diagnostics are omitted. At most 256 supplied events, 4 MiB
aggregate XML and shipped 2 MiB per-event bounds; the log importer retains its
own 1 MiB/1000-row limits. Fixed detached refusal is
event_window_correlation_refused. Frozen tuples and fresh metadata preserve
determinism under input ordering. No app mount, network, query, command, live
server, credentials, installation, Git or CI operation is involved.

Focused tests use invented Sysmon XML and actual shipped normalized admission,
including exact links/late state, missing sides, partial/empty evidence, content
conflict, unsupported XML/time, ordering, redaction, immutability and fixed gates.
Configured Windows collection, trustworthy record IDs/transport custody, native
log integration and any live detection proof remain independent follow-ons.

Initial focused run: four tests in 0.019 seconds, two passed, one failed and one
errored. Both issues were fixture setup: the ordering test regenerated differently
ordered raw log bytes (correctly changing source custody digest), and the forged
object helper accessed missing fields before invoking the contract. One bounded
test-only correction pins the same log receipt for ordering and supplies a valid
empty window for malformed endpoint-input checks. Production source unchanged.

Corrected focused verification on 8 December 2026: **4 tests passed in 0.053
seconds**, exit 0. Installed Python command: `python -B -m unittest discover -s
tests/contracts/detection -p test_event_window_correlation.py -v`, UTF-8 mode.
These two runs are the complete verification chronology. Final hashes are sent
to Main separately; independent review and integration remain Main-owned.
