# Passive finding revision comparison

This pure contract compares already supplied defensive finding observations
across explicit baseline/current revisions. It does not run a detector, reproduce
a condition, access a target or establish remediation.

## Exact files

- `packages/contracts/findings/retest.py`: 10100 bytes; SHA-256
  `a4891556520b1ad7e431e629a6c34eeb733b3b0fc20335d96d25d3ea8fd7212d`.
- `tests/contracts/findings/test_retest.py`: 10402 bytes; SHA-256
  `9fd69cc961c78cb500b982543869eacde42aa356595d63d3f158c49cae5d423b`.
- `docs/phases/passive-finding-retest-proof.md`: this proof; final hash is reported
  separately to avoid self-reference.

Only these three new files belong to the change. Shipped finding identity,
deduplication and evidence Location contracts remain unchanged. No dependency or
ownership mismatch was found.

## Admission and revision binding

`compare_retest(context, *, baseline, current)` accepts a frozen `RetestContext`
with canonical nonzero case UUID string, declared scope/detector identities, and
two distinct explicit revision identities. Each revision receives an immutable
tuple of closed observation dictionaries using the shipped finding input schema.
All rows must match the context's case/scope/detector and the appropriate revision.
Changing any of those declared identities cannot silently enter the comparison.
The scope and detector are declared identifiers, not independently authenticated
permissions, target coverage or detector implementation custody.

Before calling a dependency, admission copies only exact bounded primitives and
closed plain dictionaries with exact string keys. Context slots are captured once
under an absent-slot guard. Custom scalar objects, dict subclasses, unknown keys,
malformed containers and excessive strings/references refuse without serialization
or deepcopy hooks. There are no caller-supplied status explanations or error text.

The public shipped `group_observations` validates finding identities and evidence
references using its existing Location contract. It is called over both revisions
to enforce immutable reference/association definitions across the comparison,
then over each revision separately to preserve that revision's indeterminate and
duplicate semantics. A status change across revisions is compared rather than
mistaken for an intra-revision contradiction.

References support the shipped exact byte and line/encoding rules. Redefining a
location UUID or binding an existing association to a different digest refuses
the whole result. A genuinely changed evidence object needs coherent fresh
reference/association identities. Validation is reference-metadata integrity only;
the function neither reads evidence bytes nor attests to artifact publication,
authenticity, reproduced behavior or target state.

## Outcomes and evidence meaning

Stable finding identity comes directly from the shipped case/scope/detector/subject
identity. The union of supplied subjects is sorted deterministically. Each entry
retains immutable baseline/current summaries or an explicit missing side.
Summaries retain revision, supplied status, indeterminate flag, sorted observation
identity hashes, unique evidence-reference count, deterministic evidence metadata
fingerprint and exact duplicate count. No finding body, evidence content, acquired
file, target response or raw error object is retained.

An absent baseline or current side yields `unresolved`, with fixed
`missing_baseline` or `missing_current` reason. Suspected/unresolved statuses,
missing evidence, conflicting statuses or divergent observations within one
revision follow shipped indeterminate rules and remain unresolved. Their summaries
are not discarded. Empty batches produce zero entries and do not establish that
any finding was remediated.

When both sides are determinate under the supplied contract, evidence agreement
and status agreement are compared separately. Evidence is `retained` only when
all validated reference metadata, including reference/association identities,
digests, ranges and encoding, has the same fingerprint; otherwise it is `changed`.
This is exact metadata agreement, not semantic equivalence of different objects.
Status agreement independently records retained/changed caller labels. Overall
outcome is retained only when both agree; otherwise changed. Inconclusive or
missing sides leave both comparisons unresolved. A changed status to the supplied
`rejected` label still cannot establish a fix.

Metadata always marks remediation, analysis completeness `unverified`, execution
`not_performed`, reproduction and scope authority `not_attested`, and evidence
validation `reference_metadata_only`. Existing `reproduced` status strings remain
caller assertions; this implementation performs no reproduction or attack logic.

## Immutability, determinism and bounds

The frozen result contains copied context, immutable per-subject summaries and
domain-separated baseline/current revision SHA-256 fingerprints. A revision
fingerprint binds declared case/scope/detector, its own revision identity, sorted
finding/observation/evidence summary identities and duplicate counts. It does not
change merely because the other comparison revision changes. Reordering records
or evidence does not alter the comparison. Exact duplicate multiplicity remains
visible rather than being silently dropped. `metadata()` returns fresh nested
JSON-compatible values and counts retained/changed/unresolved subjects.

At most 1000 observations are accepted across both revisions combined, using the
shipped record cap; each observation has at most 32 evidence references. Identity
strings follow the existing 200-character policy, UUIDs must be canonical, digests
are lowercase SHA-256 and evidence offsets retain the signed-63-bit upper bound.
Final canonical result metadata must fit 1 MiB before a result returns. These are
input/output bounds, not a 1 MiB process-memory claim. Empty revisions are allowed,
but their identities are mandatory and must differ.

Fixed `RetestError` codes are `invalid_context`, `invalid_revisions`,
`invalid_observations`, `context_mismatch`, `revision_mismatch`, and
`metadata_limit`. No supplied data or exception message enters diagnostics.
Dependency handlers retain only a failure flag and raise the public error after
leaving the handler; context and cause are empty. This excludes original errors
from the public exception chain without promising to erase ordinary input frame
locals. No partial result returns on failure.

## Focused synthetic evidence

Portable command, using the installed Python 3.11 environment:

```text
python -B -X faulthandler -m unittest discover -s tests/contracts/findings -p test_retest.py -f -v
```

Actual Windows result: **exit 0; 8 tests passed in 0.430s; no skips, failures or
reruns**. Only this focused module ran for the change.

Tests cover retained references, changed coherent evidence and changed status;
missing baseline/current and inconclusive/evidence-free observations; status and
same-revision evidence conflicts; exact duplicates; cross-revision reference and
association redefinition refusal; canonical case/scope/detector/revision binding;
deterministic revision fingerprints and reordering; immutable/fresh output and
independence from subsequent caller mutation; valid line and byte reference rules;
malformed evidence; closed primitive input and custom hook refusal; detached
source-bearing dependency failures; the combined 1000-record limit; exact output
cap and one-byte-lower refusal. Valid comparison blocks file opens, sockets and
subprocess creation to guard against accidental acquisition or execution.

All observations and references were newly supplied synthetic metadata. No scanner,
target access, vulnerability reproduction, attack logic, execution, database,
acquired files, network, installation, new dependency, Git, hosted action or shared
source modification occurred. No runtime resources require settlement. Linux,
CI and independent review are not claimed; review and integration remain separate.
