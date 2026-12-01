# Supplied offline NDJSON event import — OF-P08-OFFLINE-EVENT-IMPORT-A

1 December 2026. Implemented and frozen for independent review/Main delivery.
This operator command normalizes supplied event bytes with the shipped event
provenance contract. It performs no acquisition, persistence or rule execution.

From the rebuild root, supply UTF-8 NDJSON bytes through a shell pipe or redirect:

```text
python -B infra/detection/import_events.py < synthetic-events.ndjson
```

The shell supplies stdin; the command accepts no input filename or options and
opens no input path. Each line is one closed version1 record, for example:

```json
{"schema_version":1,"source_id":"synthetic-source","event_id":"event-1","mapping_version":"mapping-1","event_timestamp":null,"ingest_timestamp":"2026-12-01T06:01:00Z","original_base64":"eA=="}
```

Every shown key is required; extra/missing keys, duplicate JSON keys, wrong exact
types and unsupported schema versions are malformed records. Base64 must use the
standard alphabet, proper padding and canonical pad bits with no embedded whitespace.
Decoded originals must satisfy the existing provenance1..2MiB bytes bound. Empty
base64/empty originals refuse. Record JSON is strict UTF-8 without a BOM. JSON NaN,
Infinity, excessive nesting and trailing non-JSON content refuse. CRLF is accepted;
the record terminator is not part of the original event bytes, which come only
from strict base64. A final non-newline-terminated valid record is accepted.

EventProvenance validates stable source/event/mapping identities, preserves exact
decoded bytes/hash/count and source-time lexeme/offset/normalized UTC. Its optional
event timestamp remains unknown when null, independently of required explicit
ingest time. It retains the existing unknown-offset, malformed-time, scalar identity
and UTC-overflow policy. No source or clock authenticity is inferred. No timestamps
are read from the payload or synthesized from the clock. Original bytes may contain
non-UTF8 data. Time ordering alone does not infer lateness or replay behavior.

## Within-batch disposition rules

After record validation, `(source_id, event_id)` is the batch identity key; mapping
is intentionally not part of that key so a changed mapping cannot silently replace
the same event. Records in one key group compare the complete validated immutable
provenance, including exact original bytes and timestamp lexemes.

- One valid record: accepted, one receipt.
- All records in a group are equal: first line accepted, later lines exact_duplicate,
  exactly one receipt. Wire whitespace/key order/CRLF do not affect equality.
- Any validated records in a group differ: every record in that group is conflict,
  including earlier candidates and duplicates; no receipt and no first-winner policy.
  A changed mapping, bytes, source/ingest lexeme or unknown-time status can conflict.
- Malformed records get only a line number and malformed disposition. Their partial
  identity is never trusted for grouping. They cannot poison a valid group by
  claiming an unvalidated identity; the malformed count remains explicit.

Exact duplicates are within this supplied batch only, not durable deduplication.
Different source IDs are separate keys even when event IDs match. Reordering the
same nonconflicting groups retains sorted receipt order; per-line dispositions
reflect the supplied order and the selected first equal representative. For any
fixed ordered input, JSON output is deterministic.

## Result and failure contract

One versioned offline_event_import_batch JSON object reports record_count, counts
for accepted/exact_duplicate/conflict/malformed, sorted accepted receipts and a
line/disposition entry for every supplied record. Counts sum to record_count.
Accepted receipts include validated IDs, original_base64, SHA256/count, normalization
receipt identity and separate event_time/ingest_time with original/offset/UTC/
provenance. The result deliberately carries original accepted bytes in base64 as
data; callers must handle it as sensitive. Diagnostics and malformed/conflicting
dispositions never include raw payloads, parser text or unvalidated IDs.

Exit0 means a complete classified batch was emitted, not that every record was
accepted. In particular, an all-malformed batch exits0 with explicit counts and no
receipts. Consumers must inspect dispositions. No result is written until the
entire batch has been classified, all conflicts settled and output serialized.

Global bound failure, empty input or positional arguments exit2, stdout empty,
stderr exactly `offline_event_import_invalid_input` plus newline. Stream failures
exit74 with fixed `offline_event_import_io_failure` plus newline. The executable
uses direct descriptor write-all output so an already closed reader cannot leave
Python-buffered bytes to change exit74 at interpreter shutdown. Real output I/O
can truncate bytes, so consumers must require successful status and complete JSON.

Finite limits:8MiB total input,3MiB per raw NDJSON record excluding LF (including CR
when present),1000 records,12MiB serialized output,2MiB original bytes per accepted
event and JSON nesting4. The bounded reader consumes at most total limit+1 bytes
in chunks at most64KiB. Newline count is checked before allocating the split list.
An interior blank line is a malformed record; one terminal LF terminates the prior
record and does not add a blank record. Global excess size/count/result refuses
the entire batch rather than returning a truncated classification. Serialized
output is staged in bounded memory, not streamed as success before later input.
The byte bound is not a wall-clock deadline on an unclosed producer pipe.

## Actual focused verification

One installed CPython3.11.15 synthetic suite, no failures/retries or old-suite repeat:

```text
python -B -X faulthandler -m unittest discover -s tests/contracts/detection -p test_import_events.py -v
```

The actual workspace command used its full sibling test directory. **8tests PASS
in3.178s, exit0**, no skips or installs. Actual subprocess cases execute the command
through pipes for valid byte/time preservation, already closed output (exact74/
fixed stderr), and rejected raw path argument (exact2/no reflection), with10s
timeouts and failure child settlement. Remaining cases invoke the same main over
isolated in-memory streams. All bytes, IDs and time metadata are synthetic.

Coverage includes non-UTF8/BOM/CRLF original preservation/hash, independent source/
ingest times and absent source time, supplementary identity, canonical strict
base64 failures and duplicate keys, mixed valid/malformed UTF-8/blank/truncated
records, entire conflicting groups/no selected winner, semantic exact duplicates,
separate source keys, deterministic sorted receipts, global byte/record/count
enforcement, staged result limit refusal and exact2MiB original acceptance/excess
refusal. Result-bound test uses an injected smaller cap to exercise refusal safely.

Only import_events.py, test_import_events.py and this proof were created. Shipped
provenance, comparison and metrics remain read-only. No DB, live/credential access,
network, scanning, connector, acquisition, services, dependency edit, Git or hosted
execution occurred. Durable replay/ingestion, trusted source profiles, rules,
application/UI and full Phase8 acceptance remain separate gates. Main owns review,
integration and required delivery/CI evidence.
