# Passive rule preview over supplied Sysmon evidence

The pure evaluate adapter connects shipped EventProvenance, the public Sysmon
Process Create XML parser and rule_compile_preview.evaluate. It re-admits exact
original bytes/source/event/mapping/time primitives through EventProvenance.
Only the explicit caller source and windows-sysmon-process-create-xml-v1 mapping
are supported; duplicate source/event IDs refuse, including exact repetitions.
The public endpoint parser admits Event ID 1 version 5 and derives numeric
event_id/process_id/optional parent_process_id. No row value comes from XML text
outside that shipped allowlist, a caller-built predicate or a default PID.

Original normalized event time must agree with admitted XML event time. Unknown
or conflicting time, unsupported source/mapping and refused XML produce an empty
numeric row, deliberately unknown under the shipped evaluator. Missing optional
parent metadata remains absent; a parent selector therefore remains unknown.
Other selectors may still match when optional unselected metadata is absent.
There is no new window query or time policy; this slice binds event provenance
and requires agreement under the existing parser's timestamp precision policy.

The unchanged evaluator re-admits compiled rule/mapping/source pins and performs
only its closed numeric equality semantics on derived supplied rows. Incomplete
batches remain unknown even with a match witness; unknown records remain visible
alongside known matches/nonmatches. Empty complete batches mean only a supplied
empty result. Result observation remains offline_match with unverified provenance
and no native alert, deployment or backend authority. pySigma/native equivalence
and source completeness remain unestablished.

Metadata binds canonical source-scope and original-event manifest hashes,
normalization and endpoint receipt identities, exact original content hash/size,
derived row hash and fixed derivation disposition. The row ID is the opaque
original normalization identity; derived row hashes directly link to the shipped
evaluation's match/nonmatch/unknown references. No XML, process values, original
source/event names or source diagnostics are returned. Canonical ordering makes
the immutable receipt independent of supplied tuple order. Raw content changes
change custody pins even when the selected numeric fields remain equal.

Bounds are 256 events, 4 MiB aggregate original bytes and the shipped 2 MiB
per-event limit, XML geometry and numeric row limits. Invalid primitive input,
duplicates, forged compiled pins and dependency refusals map to fixed detached
rule_event_preview_refused without formatting input exceptions. The only files
changed are this adapter, focused tests and proof. No shared edits, app mount,
acquisition, query, network, credentials, external tools, service, Git or CI
operation occurs. Synthetic tests exercise actual shipped provenance/XML/rule
paths, exact direct-row parity, unknown and incomplete witness behavior, optional
parent fields, custody changes, ordering, metadata omission, forgery and bounds.

On 17 December 2026 the single focused installed-Python run passed **5 tests in
0.052 seconds**, exit 0. Command: `python -B -m unittest discover -s
tests/contracts/detection -p test_rule_event_preview.py -v`, UTF-8 mode. No other
module was run. Final three-file hashes are sent to Main separately; independent
review, CI and integration remain separate gates.
