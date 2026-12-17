# Supplied numeric rule mapping preview

This P08.06 slice compiles one closed Sigma-style data profile into immutable
typed numeric predicates. It emits no query string or executable program. The
[Sigma Rules Specification](https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html)
informs the title/id/logsource/detection structure and flat selection/condition
shape. This implementation is deliberately a named numeric-row profile, not a
claim of general Sigma or native backend equivalence. In particular Sigma's
broader string/case conventions, modifiers and source taxonomy require separate
compatibility work.

Source is a UTF-8 JSON-serialized mapping supplied through the shipped immutable
RuleRevision source container, retaining its historical sigma-yaml-source-v1
declaration. Only JSON form is parsed here; arbitrary YAML syntax, anchors/tags,
document streams and pySigma parsing are unsupported. Required root keys are
exactly title, id, logsource, detection. ID is a canonical UUIDv4 matching the
revision's rule ID. Logsource is exactly windows/process_creation. Detection is
one flat selection plus condition=selection. Only unmodified EventID, ProcessId
and ParentProcessId with exact unsigned integer values are admitted; clauses AND.
Strings (including numeric strings), booleans, lists, null, wildcards, modifiers,
multiple selections, other conditions/logsources and extra keys refuse with
closed unsupported codes rather than approximation.

Mapping explicitly names a revision and a subset of fixed source-to-row fields:
EventID/event_id, ProcessId/process_id and ParentProcessId/parent_process_id.
Compilation requires exact expected rule identity and mapping digest; output
binds rule/source/mapping hashes, profile and sorted typed predicates in a
deterministic versioned digest. Existing RuleRevision re-admits source/lineage.
Evaluation re-compiles original admitted data and checks pins/predicates, rather
than trusting a forged compiled result.

Supplied test rows have only row_id and a bounded numeric fields map. The profile
requires event_id=1; missing/wrong profile fields or missing selected fields are
unknown, never false absence. Rows are caller-normalized test data, not attested
Sysmon originals. At most 256 rows and 128 KiB canonical row metadata are admitted;
source has the shipped 64 KiB limit and JSON depth four. Duplicate row IDs,
unsupported row keys/types and invalid numbers refuse. Output contains only
hashed row references, input/compiled pins and counts represented by tuple lengths.
No original row content or rule body is projected. Missing coverage/incomplete
batches remain unknown even with a match witness. Empty complete supplied tests
are empty_supplied_result only. The shipped result_observation profile records
offline_match and always leaves native alert/deployment/backend authority
unestablished; the derived receipt reference authenticates no external fact.

pySigma artifact installation/version/license custody, backend pipeline mappings,
YAML/full-language support, native query output, execution and equivalence tests
remain unresolved. No executable query/CLI, telemetry connection, scanner,
exploit/test payload, dependency edit, Git or workflow operation is involved.
Focused invented tests cover exact numeric behavior/pins, unsupported constructs,
mapping revisions, forged compile objects, row admission and unknown truth levels.

On 9 December 2026 the single focused installed-Python run passed **5 tests in
0.020 seconds**, exit 0. Command: `python -B -m unittest discover -s
tests/contracts/detection -p test_rule_compile_preview.py -v`, UTF-8 mode. No
other module was run. Exact hashes are returned to Main separately; independent
review, CI and integration remain open.

## Closed primitive comparison correction

Independent review found compiled fields could reach equality before primitive
admission, and outer row keys could reach set operations before exact-string
checks. Compiled digest fields and tuple/Predicate fields are now captured,
bounded, re-admitted and copied before equality; original source digest is also
checked. Row keys require exact plain strings before set/lookup; admitted field
maps are detached. Fixed internal refusal codes use a separate private carrier;
public input exceptions are mapped without reading their code or formatting them.
Regression coverage supplies hostile scalar/digest/predicate fields and colliding
dictionary keys, with zero admitted comparison/hash/format hook calls. Prior
five-test source freeze remains recorded in Main; one changed module run follows.

Changed focused verification on 9 December 2026: **6 tests passed in 0.025
seconds**, exit 0, using the same installed Python/UTF-8 command above. No other
module or live runtime was run. Revised exact hashes are sent separately.
