# Supplied passive finding identity — OF-P06-PASSIVE-FINDING-IDENTITY-A

1 December 2026. Implemented/frozen for independent review and Main delivery.
This pure boundary groups caller-supplied passive defensive review observations.
No scanner, target, exploit, reproduction command or service is invoked.

`group_observations(records)` accepts a materialized tuple of at most1000 closed
dict records. Each requires exactly case_id, scope_id, detector_id, subject_id,
observed_revision, status and evidence. Case ID is a canonical nonzero UUID string.
Other IDs/revision are strict1..200-character strings without leading/trailing
whitespace, controls or UTF16 surrogate code points; supplementary Unicode scalars
remain valid. There is no interpretation of subject strings as paths or commands.
Status is exactly suspected/reproduced/rejected/unresolved. Empty batches return
an empty immutable result. Unknown fields, coercions and excess bounds reject.

Evidence is a tuple of at most32 closed location dicts per observation, each with
exact id/association_id/sha256/kind/start/end/encoding keys. The accepted evidence
Location DTO validates byte half-open and line inclusive ranges/encoding. The new
boundary first requires canonical nonzero string UUIDs, lowercase64hex SHA256,
strict integer offsets bounded by2^63-1 and correct exact field types. Byte and
line semantics remain those of the shipped DTO. No supplied Python UUID object
or mutable Pydantic DTO is retained; validated values are copied into frozen
EvidenceReference records and tuples. Input dictionaries can then change without
changing the result.

Same location ID with conflicting reference content anywhere in a batch is an
evidence_reference_conflict integrity refusal of the entire result. Duplicate
location IDs within one observation refuse. Same reference reused consistently
across findings is valid. References are sorted by location ID, so evidence order
does not change observation identity. The contract cannot verify actual artifact
bytes, location ownership or case/association authority without external evidence
and grants. No integrity checks against live/storage data are implied.

## Identity, duplicates and conflict semantics

Stable finding identity is a versioned SHA256 of case/scope/detector/subject only.
Observation identity additionally binds observed revision, supplied status and
all immutable evidence references, including location/hash/range/encoding. Thus
evidence revisions change observation identity without creating a new finding.
The identities bind caller-declared values; they do not attest source authenticity.

Exact equal observations deduplicate within each finding, with the additional
occurrences counted separately as exact_duplicates. Unique observations are never
dropped. Group ordering is canonical by the four key fields, observation ordering
by its versioned identity; repeat imports of the same supplied batch and arbitrary
input permutations produce equal immutable grouped results and counts.

status_conflict is true when unique observations report different statuses,
including across revisions. revision_conflict is true when one observed_revision
has multiple distinct observations, including differing evidence with equal status.
Neither case selects a last/latest winner: revisions are opaque identities, not
ordered clocks. Different revisions with equal status and changed references can
remain coherent history. A caller must provide a new revision for distinct evidence
if it intends separate revision history rather than same-revision divergence.

supplied_status retains the common status when exactly one is present, otherwise
None. indeterminate is true for any status/revision conflict, suspected/unresolved
status or observation lacking evidence. Even a supplied reproduced/rejected status
with consistent references is not verified reproduction, a negative finding, an
authorization grant or a testing verdict. It remains only a supplied assertion.
The name supplied_status and explicit flags prevent treating grouping as assessment.

Counts report supplied occurrences, unique observations, exact duplicates, findings,
conflicting findings, indeterminate findings and unique observations by each status.
Status counts use unique observations, not duplicate import multiplicity. A conflict
can retain both reproduced and rejected counts. No persistence, durable dedup index,
cross-batch reconciliation or finding lifecycle transition is performed.

## Actual focused proof and preserved failure

Existing CPython3.11.15, synthetic records only; first invocation:

```text
python -B -X faulthandler -m unittest discover -s tests/contracts/findings -p test_identity.py -v
```

Actual workspace invocation used its full sibling directory. First result:
**8tests in0.020s,7passed/1failed, exit1.** The traceback-safety test embedded its
sensitive marker directly in the source line making the failing call; normal
Python traceback formatting copied that caller source line. The contract error
was fixed invalid_evidence with no cause/context. This was a test fixture defect,
not a demonstrated parser diagnostic leak. The failed result remains evidence.

One bounded fixture correction moved the supplied record construction before the
try/call line, leaving the safety assertions intact. Only the affected test was
then run: `test_identity.FindingProof.test_errors_do_not_echo_supplied_diagnostics`.
**1test PASS in0.004s, exit0.** No full corrected8case aggregate is claimed or rerun.
The other7cases passed against unchanged product source in the original invocation.
No dependency/install or unrelated accepted suite was run.

Synthetic cases cover repeat/permutation equality and exact duplicate counts,
stable finding versus observation/revision/evidence identity, changed case/scope/
detector/subject IDs, mixed supplied statuses and same-revision divergence without
discarded observations, empty/missing evidence and indeterminate outcomes, accepted
line/byte DTO semantics and invalid bounds/types/encoding/digests, immutable copied
references, global reference redefinition refusal, evidence-order invariance, closed
record/count/ref limits, strict scalar/UUID handling and fixed errors with safe
formatted traceback. Tests perform no commands or target interaction.

Only findings/identity.py, findings/test_identity.py and this proof are authored for
this assignment. Evidence DTOs and shared contracts remain read-only. No live data,
credentials, active scanner, privilege, reproduction, target, DB/network, runtime
service, dependency, Git/GitHub or hosted execution occurred. Main owns review,
integration and required CI. Wider OF-P06 assessment/workflow acceptance remains
separate from this supplied passive identity boundary.

## V2 association digest integrity correction

Independent review found that v1 checked immutable content per location ID but
allowed two distinct location IDs to reference different artifact digests for the
same association. Main preserved all three exact v1 files before correction.
The existing seven-pass/one-fixture-failure and focused fixture correction above
remain historical and do not establish this missing association invariant.

The batch validator now pins one SHA256 per association_id across all findings,
observations and location IDs. Any disagreement refuses the entire result with
fixed association_digest_conflict, before grouped output is returned. Consistent
distinct locations may retain different valid ranges/encodings under the same
association digest; this does not deduplicate distinct location references.
Existing location-ID immutability, observation/finding identity, exact duplicates,
conflict flags and supplied-status semantics are unchanged.

The positive changed-evidence fixture now uses a distinct association for its new
artifact digest, preserving its intended revision-history scenario. The new direct
regression rejects different digests within one observation and across distinct
findings/location IDs in both input orders. It accepts multiple locations/ranges
for the same digest, confirms all immutable references survive and preserves
permutation determinism. This is consistency of supplied metadata, not a check
against acquired bytes, storage or authenticated case/association ownership.

Exactly one changed focused suite invocation used the same existing interpreter
and test_identity.py discovery command. **9tests PASS in0.017s, exit0**, no skips,
failures, retries or unrelated suite. Synthetic supplied records only. Only the
same three source/test/proof paths changed; no target/service/install/shared/Git
operation. V2 is frozen for independent delta review and Main delivery.
