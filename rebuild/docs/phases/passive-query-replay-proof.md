# Canonical passive query replay receipt

The bounded `create`, `parse` and `replay` contract serializes the shipped typed
Sysmon query preview. The closed versioned receipt binds source, exact original
window lexemes, every admitted typed selector, explicit result limit, fixed
profile, preview digest and complete policy content/revision. There are no omitted
defaults on the wire. Canonical ASCII JSON sorts keys and selector/allowlist order
and includes exactly one terminal newline. Exact SHA-256 identifies that wire.
Unknown keys/schema, duplicate JSON keys, noncanonical bytes, missing fields and
altered preview digest refuse with fixed detached passive_query_replay_refused.

Policy is an explicit trusted-caller object, not an authority assertion extracted
from serialized data. It requires a revision, source/profile, selector allowlist
and finite byte/record/result/window limits no wider than shipped caps. Replay
requires equality with the caller's current fully admitted policy, including
revision and content. Stale revisions, same revision/different content and changed
source refuse before filter evaluation. Request bounds and fields cannot exceed
policy. Records/bytes are checked against policy, then the exact admitted Request
is passed to existing query_preview.apply; no filter logic is duplicated.

Receipt input is at most 8192 bytes and shipped JSON depth four. Policy limits are
at most 256 records, 4 MiB original bytes, 100 results and 86400 seconds; caller may
tighten them. Selector fields remain the shipped five exact Process Create fields.
No language, arbitrary scripting, connector, capability issuance, live collection
or network execution exists. Caller must provide observation time and completeness
for every replay; neither defaults from the receipt or ambient state. Result
contains immutable receipt/policy hashes and the shipped metadata-only result,
binding supplied event identities, matched references and scope/coverage semantics.
Known-empty supplied filter remains distinct from partial/unknown data. Source
coverage remains unknown and native alert unestablished. Serialization establishes
integrity of a declared plan, not signatures, authenticated policy issuance or
permission to execute a query. There is no persistent storage or app integration.

Focused synthetic tests use actual shipped provenance/XML/typed filter behavior:
canonical round trip, exact result parity, no default widening, stale/mismatched
policy with zero filter calls, effective bounds, allowlisted selectors, missing
fields, byte/digest tampering, empty versus incomplete and unknown records.
No credentials, external source, network, runtime, installation, Git or workflow
edit is involved. Actual execution evidence and final hashes follow the run.

On 9 December 2026 the single focused installed-Python run passed **5 tests in
0.015 seconds**, exit 0. Command: `python -B -m unittest discover -s
tests/contracts/detection -p test_query_replay.py -v`, UTF-8 mode. No other module
was run. Exact final hashes are returned to Main separately; independent review,
CI and integration remain open.
