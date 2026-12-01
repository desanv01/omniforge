# Supplied event provenance normalization — OF-P08-EVENT-PROVENANCE-A

1 December 2026. Implemented and independently reviewed for standalone delivery.
This standalone OF-P08.03 boundary accepts one supplied event's original bytes
and explicit observed metadata. It does not acquire, parse or execute the event.

`EventProvenance(source_id, event_id, mapping_version, original_bytes,
event_timestamp, ingest_timestamp)` requires stable nonempty scalar-valued IDs and
immutable `bytes` of length1..2MiB. It preserves those exact bytes, including BOM,
whitespace, line endings and non-UTF8 data, calculates their SHA256 and byte count,
and retains the supplied mapping version. It never decodes, reserializes or replaces
the payload. Caller-supplied hashes and derived fields are not constructor inputs.
Frozen records and immutable bytes protect ordinary references from later mutation.
These limits apply to materialized input, not allocations performed by a caller.

Event and ingest timestamp lexemes are independent. The event lexeme may be None;
that produces an explicit unknown time with no original/offset/UTC. Ingest time is
required and supplied explicitly; there is no clock read, event-time substitution
or default. Invalid nonempty timestamps reject with fixed role-specific errors,
so missing source event time remains distinct from malformed input.

Normalization reuses the accepted evidence capture parser. Both timestamps retain
their exact source lexeme, original numeric offset or Z, normalized aware UTC and
supplied provenance. The boundary narrows that policy to ASCII RFC3339 with T,
seconds, explicit offset and optional1..6 fractional digits, at most32 characters.
Naive timestamps, whitespace, invalid dates/offsets, leap seconds, overprecision
and UTC overflow reject. `-00:00` is rejected because it denotes an unknown local
offset; silently treating it as a supplied UTC offset would invent certainty.
Positive numeric offsets up to23:59 follow the existing capture policy. This is
not a timezone-database lookup: no named zone or daylight-saving inference occurs.

Both source/ingest times are observed caller metadata. The contract cannot attest
that a timestamp was extracted correctly from the bytes or that the source clock
was accurate. It does not require event time to precede ingest time: skew, later
source timestamps and missing source time remain evidence for subsequent policy.
Original offset is not a named geographical timezone.

The versioned `identity` binds source ID, stable event ID, mapping version, exact
byte digest/count and both original timestamp lexemes. Different spellings of the
same UTC instant keep different provenance receipt identities. It is not a stable
deduplication/replay key; a later acquisition layer must define event identity and
deduplication policy. IDs and versions reject ASCII C0 controls, DEL and surrogate code points while
admitting valid supplementary Unicode scalars. No original comparison or metrics
identity/cache contract is changed by this standalone receipt.

Malformed inputs produce fixed EventProvenanceError messages without rejected
lexemes or parser exception cause/context. Source IDs/versions in a valid receipt
are caller declarations, not authenticated provenance or a trusted source grant.
The bytes are excluded from automatic record repr; callers must still control
where full records and original data are displayed or persisted.

## Actual focused verification

One existing pinned CPython3.11.15 environment ran only this new test module:

```text
python -B -X faulthandler -m unittest discover -s tests/contracts/detection -p test_event_provenance.py -v
```

From the rebuild root, that is equivalent to the actual invocation from the
workspace with its full sibling test directory. **7tests PASS in0.085s, exit0**,
no skips, failures, retries, installs or existing-suite repeat. Tests use synthetic
supplied bytes/time metadata and the installed accepted capture dependency.

Coverage includes BOM/CRLF exact byte preservation/hash, optional absent event
time versus malformed/required ingest time, independent event/ingest instants,
positive/negative offset date rollover, equal UTC with unequal lexeme identities,
unknown offsets, leap seconds, calendar/offset/precision/ASCII/UTC-overflow refusal,
safe exception traceback context, exact2MiB boundary and excess/empty refusal,
arbitrary non-UTF8 bytes, mutable-input rejection, frozen derived data, source/event/
mapping/content/time identity changes, skewed ordering and surrogate-versus-scalar
identities. There is no source or target access behind these supplied fixtures.

Only event_provenance.py, test_event_provenance.py and this proof are authored for
this assignment. Existing capture/comparison/metrics definitions remain read-only.
No acquisition, durable ingestion, DB, connector, scan, rule/evaluator/backend,
provider, service, dependency, Git or GitHub operation occurred. Persistence,
deduplication/replay, real source parsing, trusted provenance, UI and integrated
Phase8 acceptance remain later gates. Main owns review, CI and delivery.
