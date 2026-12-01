# Optional provider artifact-list tool

answer accepts explicit keyword-only artifact_listing=CaseArtifactListing(case_id,
execute), default None. Trusted application code supplies the exact fixed case and
the shipped bind_artifact_list callable, owning its authenticated principal context,
connection lifetime and non-concurrent connection use. A mismatched case or invalid
capability refuses before provider/store use. No route auto-enables this capability;
the bound database adapter is read-only and unexecuted in this slice.

Without the capability the existing tools/prompt/range behavior remains unchanged.
With it, list_case_artifacts is advertised using its shipped closed parameter schema.
Both tools share the4096UTF8byte/character single-object wire parser, duplicate/
nonstandard-constant refusal and fixed errors. Typed list arguments supply bounded
limit/cursor only, never case/principal/grant overrides. Existing read_evidence_range
location wire shape and admitted-location checks remain unchanged.

Before any metadata read, reserve256 +1024*requested_limit bytes against the shared
tool_bytes budget. This is a conservative serialized metadata-message allowance,
not blob bytes read or exact provider token use. Each row has only three UUIDs,
64hex hash, bounded integer size/revision, ASCII media type<=128characters and fixed
keys;1024bytes/row plus256page/cursor overhead safely bounds compact ASCII JSON.
Never refund the allowance on a smaller/empty page, authority denial or failed read.
Repeated pages and actual range bytes consume the same cumulative budget. Tight
budgets reject before invoking the listing reader.

The bound listing capability performs fresh case authority checks before read/return;
answer additionally checks current profile authority/cancellation before and after
listing. Projection is validated/detached again, with row/count/cursor bounds, fixed
metadata allowlist and no names/warnings/raw excerpts. Serialization is compact ASCII
JSON and capped by the reserved allowance. Fixed forbidden/tool_failure/invalid_schema/
budget/canceled results retain already-dispatched known usage. No raw callback error.

Listing does not add locations to trusted context or the successfully read-location
set. Listed associations/hashes alone never authorize citations. A separate successful
admitted range read is still required before citing a location; foreign range IDs
remain forbidden. No search/run tool or provider capability flag is enabled here.

Focused fake-only command from sibling root:

```text
python -B -m unittest discover -s tests/contracts/providers -p test_provider.py -v
```

Synthetic cases call the normal answer entry point using scripted transport,
in-memory unused SecretValue fixtures and typed supplied metadata. They cover absent/
explicit capability, pre-provider case mismatch, validated metadata-only projection,
invalid wire, foreign/unpublished/malformed page, revocation/cancellation, budget
refusal before read, repeated-page charges and listing versus range citation eligibility.
The actual SQL binder, DB, credentials, provider/network/service, installation and
Git are not invoked or modified. Actual core connection integration and live-provider
behavior remain separately owned gates. Existing auth/budget/runtime limitations apply.

Executed once with the existing prepared interpreter:24tests passed in0.507s,
exit0. No failed or repeated run. Only unused test import/proof result changed after
execution; no behavioral implementation change. Main review/delivery remains pending.
