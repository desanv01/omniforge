# Supplied result observation levels

The pure metadata-only `report` contract distinguishes `offline_match`,
`shadow_observation`, `native_query_observation`, `actual_alert_evidence`,
`deployed_rule_evidence` and `unknown`. Levels are categories of explicitly
supplied synthetic evidence, not an ordering of authority or an attestation that
an external action occurred. All levels retain `not_established` for backend
authority, actual alert, deployment and negative verdict, plus unverified source
completeness. Even an asserted alert/deployment receipt cannot change these fields.

Each report binds an observation ID, synthetic fixture/revision/input digest,
explicit supplied outcome, and typed receipt identity/digest references. Roles
are closed by level: marker coverage belongs to shadow observation and cannot
become alert or deployment evidence. References bind caller-supplied metadata
only; receipt contents, origin, signatures and external authenticity are not
validated. A caller can mislabel metadata, but cannot obtain verified authority
from this contract. No arbitrary original body, backend response, status text,
diagnostic or file path is accepted. This is a reporting contract, not a native
query adapter, deployment client, alert verifier or general evaluation engine.

`observed`, `empty` and `unknown` supplied outcomes remain distinct. Missing
references yield unknown even with an observed/empty assertion. Explicit unknown
is never converted into empty. A referenced empty offline/shadow/query result
means only `empty_supplied_result`; it grants no absence/completeness claim.
Empty alert/deployment evidence remains unknown. The explicit unknown level
accepts only unknown and no references. There is no implicit promotion between
levels and no completeness flag or caller-controlled authority field.

All fields are re-admitted as exact bounded primitives, copied into frozen
objects, and references sorted for deterministic canonical JSON SHA-256. Metadata
returns a detached copy. At most 32 references are accepted; IDs and fixture
revisions use 1–100 ASCII token characters; digest fields are 64 lowercase hex
characters. Duplicate reference identities refuse, including conflicting
definitions. Missing slots on forged exact input objects, unsupported enums,
custom types and malformed scalars yield fixed detached
`invalid_result_observation` without original exception context.

Focused synthetic tests cover all levels and authority invariants, empty versus
unknown and missing evidence, incompatible role refusal, deterministic identity,
immutability, forged inputs and limits. One test binds the digest of a real
shipped marker_coverage receipt with unresolved supplied data; it establishes no
external marker source or active alert. No rule engine/native query, deployment,
credentials, target, acquisition, WSL, external service, network, DB, install,
shared edit or Git operation is part of this slice. Actual focused execution
evidence and final hashes follow the single module run.

On 2 December 2026 the single focused run passed **5 tests in 0.005 seconds**,
exit 0. Installed Python command: `python -B -m unittest discover -s
tests/contracts/detection -p test_result_observation.py -v`, with UTF-8 mode.
No other module or runtime was run. Exact final three-file hashes are reported
to Main separately; independent review and integration remain separate gates.
