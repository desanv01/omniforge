# Typed supplied Sysmon query preview

P09.02's independently ready passive slice uses a closed Request with explicit
source, inclusive start/end and an AND tuple of exact selectors. Fields are only
process_id, parent_process_id, event_record_id, process_guid and parent_process_guid.
IDs are exact unsigned 32-bit integers (record ID 64-bit); GUIDs use canonical
lowercase brace notation. Duplicate selectors refuse. No query language, command,
wildcards, regex, paths or arbitrary field names are admitted. Fixed profile is
the shipped Sysmon Process Create XML Event ID 1 version 5.

Preview re-admits bounded primitives, canonicalizes selector order and binds the
typed request, mapping and effective byte/record/result limits into a digest. A
human-readable summary expresses the same admitted selectors used by apply.
Application accepts only supplied EventProvenance records, re-admits original
bytes/time declarations, and reuses the shipped endpoint XML parser. Source and
mapping must agree; original XML time must match normalization time. Unsupported
records and unknown/conflicting/future times cannot produce a known-empty result.
Exact source/event duplicates refuse. Known outside-window rows are filtered out.
Missing optional process metadata does not equal an explicit selector value.

Limits are 256 supplied records, 4 MiB aggregate original bytes, shipped per-event
bounds, one-day window, five selectors and 1–100 returned references. Result-cap
truncation is explicit incomplete with exact matched count over inspected records.
Partial batches and not-yet-closed windows remain incomplete, including empty
input. Known-empty means only no selected match among a caller-declared complete
supplied closed-window batch; source coverage is always unknown. No native query,
server completeness, alert, source authority or broad administrative grant follows.
Input digest binds original receipt identities, completion declaration and explicit
observation time. Results retain only receipt/content/endpoint identity hashes.
Fixed detached failures use passive_query_preview_refused. Frozen copied objects
and tuples are deterministic; raw event bodies/process fields are not returned.

This is a preview/local-filter contract, not persisted query storage, scoped
capability issuance or a native source adapter. Those P09.02 integration steps
remain Main-owned follow-ons. Synthetic tests exercise actual provenance and XML
admission, exact same-filter behavior, canonical digest, empty/partial/unknown/cap
distinctions, bounds/forgery and no query-language admission. No network, connector,
credential, live collection, app mount, installation, Git or workflow edit occurs.

On 8 December 2026 the single focused run passed **4 tests in 0.009 seconds**,
exit 0. Installed Python command: `python -B -m unittest discover -s
tests/contracts/detection -p test_query_preview.py -v`, UTF-8 mode. No other module
was run. Final three-file hashes are sent to Main separately; independent review,
required CI and integration remain open.
