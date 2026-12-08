# Supplied log platform windows

The actual offline importer supports `splunk-results-json-v1`, pinned source
version `splunk-enterprise-9.0-results-json`, using the documented JSON export
from the [Splunk search results endpoint](https://help.splunk.com/en/splunk-enterprise/search/search-manual/9.0/export-search-results/export-data-using-the-splunk-rest-api).
The closed envelope contains init_offset, messages, preview and results. The
selected projection requires each result to contain event_id, _time and _raw.
Event IDs are explicit projected source identities, never invented row numbers;
_time must satisfy shipped provenance timestamp policy. Other result mappings,
streaming jobs/export preview envelopes, aggregate/multivalue rows, scalar epoch
times and other vendor releases are unsupported. No vendor query is performed.

The complementary `normalized-event-ndjson-v1` source version `event-provenance-v1`
uses the shipped NDJSON importer and its original event receipts. Splunk mapping
reuses EventProvenance and the shipped receipt projection; duplicate-key/depth
admission reuses importer helpers. Source/window context requires explicit source,
version, mapping, inclusive start/end, observation timestamp and transport-complete
boolean. There is no ambient clock or ingest default. Splunk's supplied observation
time is explicitly labeled observation_time_not_actual_ingest, rather than
attested original ingest time. Normalized NDJSON retains caller ingest provenance
and reports late_ingest separately from unknown or outside-window events.

Raw original source SHA-256/size, context, exact event content hashes/byte lengths,
normalization receipt identities and original/UTC event timestamps are bound in
immutable deterministic metadata. Stable source/event identity is hashed; body,
original IDs, source messages and parser diagnostics are omitted. Duplicate or
conflicting Splunk identities remain unresolved; NDJSON retains shipped grouping
semantics. Unknown time, foreign mapping/source, source messages, preview/nonzero
offset and malformed/truncated data cannot yield a complete receipt. Partial
valid rows remain visible with unresolved reasons. Empty input in the Splunk
profile is malformed/unknown, not a successful empty export.

`verified_empty_supplied_window` means only an admitted explicit empty results
array (or empty normalized stream) plus caller-declared transport completion and
no unresolved evidence. That verifies emptiness of the supplied response, not
vendor query execution, full source coverage or real-world absence. Completion
declaration authenticity is external; metadata always marks query_execution
not_verified, source_coverage unknown and alert not_established. A last row or
empty byte return cannot create vendor authority. Missing transport completion
is partial, including valid empty response data.
Observation before the supplied window ends remains unresolved even with an
explicit completion declaration and empty data.

Bounds: 1 MiB source bytes, 1000 rows, shipped depth four and identity/timestamp
limits, window at most one day. Unsupported source versions produce explicit
unsupported_source_mapping. Fixed detached outer refusal is
log_window_observation_refused. Comparisons re-admit retained original bytes and
require identical source/version/profile/mapping/window. Older observation is
stale; same observation/context/source is replay; conflicting same observation
does not replace it. Unresolved receipts suppress deltas. Complete comparisons
report hashed IDs added, absent-in-supplied-candidate or changed body/event time;
import time alone is not an event revision. No deletion or source completeness is
inferred. Frozen events and detached metadata protect the returned snapshot.

Configured authenticated read-only Splunk query, selected source authorization,
pagination/termination and transport custody, vendor compatibility, cluster/native
adapter and runtime acceptance remain unverified integration gates. No credentials,
endpoint/cluster, query, command, app/UI, database, runtime or Git operation is
part of this proof. Synthetic focused tests exercise both actual parsers, empty,
partial/truncated/late/unknown distinctions, scope/version, conflicts and comparison.

Initial focused run on 8 December 2026 passed 6 tests in 0.016 seconds. Final
source inspection identified a missing pending-window gate for empty responses.
One bounded correction adds window_not_closed_at_observation and a regression
that keeps a not-yet-ended empty window unresolved. One focused correction run
follows; no broader suite or actual query was run.

Corrected focused run: **6 tests passed in 0.020 seconds**, exit 0. Installed
Python command: `python -B -m unittest discover -s tests/contracts/detection
-p test_log_window_observation.py -v`, with UTF-8 mode. These two runs are the
complete verification chronology. Final hashes are returned to Main separately.

## Same-instant comparison correction

Independent review found the stale branch used normalized UTC while the equal
branch used original observation strings. Equivalent RFC3339 offset spellings
could therefore enter the forward-delta branch. Both temporal branches now use
parsed instants. Original strings and digest rules remain unchanged: different
receipt digests at the same instant conflict with zero deltas, including a changed
observation lexeme with identical raw source bytes. Exact receipt replay remains
replay. A focused regression exercises both offset directions, changed source,
unchanged source and exact replay. Prior proof chronology above is preserved.

Changed focused verification on 8 December 2026: **7 tests passed in 0.019
seconds**, exit 0, using the same installed Python/UTF-8 command above. No other
module or runtime operation was performed. Revised hashes are sent separately.
