# Immutable supplied passive rule revision — OF-P08-OFFLINE-RULE-REVISION-A

1 December 2026. Implemented/frozen for independent review/Main delivery.
This pure contract captures bounded caller-owned rule source and revision lineage.
It performs no parsing, compilation, evaluation, execution or access operation.

`RuleRevision(rule_id, version, declared_format, source_bytes, ownership,
parent_version=None, parent_identity=None, parent=None)` is a frozen supplied
record. Rule ID/version follow the existing scalar identity convention: exact
nonempty strings up to200characters, no padding, control characters or explicit
UTF16 surrogate code points. Valid supplementary scalars remain valid. IDs are
opaque caller-selected logical identities; no path or global registry is consulted.

Source must be immutable bytes,1..65536bytes, strict UTF-8 without NUL and not only
whitespace/BOM. BOM, CRLF, trailing newline, Unicode and every other accepted source
byte are preserved exactly. There is no normalization, decoding replacement or
reserialization. Source bytes and all admitted ancestor source bytes remain only
in the immutable records, with source/parent excluded from automatic repr.

The only admitted format declaration is sigma-yaml-source-v1, intended for supplied
passive declarative Sigma YAML source. No YAML engine or Sigma parser is used;
arbitrary nonempty text may therefore pass the byte-level contract without being
valid YAML/Sigma. Admission is not rule behavior validation or a safety verdict.
Ownership must explicitly be caller_asserted_owned, which is a caller declaration,
not evidence of intellectual property ownership or an access/authorization grant.

## Identity and parent linkage

The domain-separated passive-authored-rule-revision-v1 SHA256 identity binds schema1,
logical rule ID, version, declared format, exact source SHA256 and byte length,
ownership declaration and optional parent version/identity. Source identity uses
cryptographic SHA256 content addressing, not a behavioral-equivalence claim. A
newline/content change, changed version/rule or changed admitted parent changes the
revision identity. Metadata serialization is canonical sorted ASCII JSON.

A root has no parent and no parent references. A child must receive the admitted
parent record AND both explicit parent references, exactly matching that parent's
version and computed identity under the same logical rule. An equal-version parent
with different content cannot substitute under a stale reference. Parent objects
are re-admitted using current byte/format/identity checks before linkage is trusted;
a bare malformed exact-class object refuses with a fixed error. No supplied digest
or caller's object type alone establishes parent admission.

At most16records including the current revision are admitted in a parent chain;
cycles and reuse of any version within that known lineage refuse. Each ancestor
has the same logical rule and validates its own parent linkage. There is no latest-
version selection, implicit reference repair or global uniqueness service. Two
branches can independently reuse a version with different content identities;
only this supplied known lineage is checked. A later store must enforce its desired
global version/branch policy. Parent records may be shared immutably, not copied
to metadata or external storage here.

`metadata()` returns a fresh body-free dict with schema/domain, IDs/version/format,
source hash/count, parent references, ownership assertion and computed identity.
It explicitly reports parsing/compilation not_performed and behavior unverified.
`canonical_metadata()` provides deterministic portable JSON. Mutating a returned
projection cannot alter the record or future projections. No rule body or parent
body is included. Metadata IDs remain caller declarations, not a secret detector;
callers must not place sensitive body content into identity fields.

Fixed RuleRevisionError values distinguish invalid identities/bytes/UTF-8/text,
source cap, unsupported format, missing ownership assertion, invalid parent,
unadmitted/mismatching references, wrong rule, reused lineage version and lineage
cap. Invalid source decoding errors are raised outside decoder handlers, without
source diagnostics or cause/context. Construction is all-or-refusal: no partial
revision/metadata is returned. Limits concern materialized supplied objects, not
upstream allocations or source acquisition.

## Actual focused synthetic evidence

One existing pinned CPython3.11.15 synthetic module:

```text
python -B -X faulthandler -m unittest discover -s tests/contracts/detection -p test_rule_revision.py -v
```

Actual workspace invocation used the full sibling directory. **8tests PASS
in0.047s, exit0**, no skips/failures/retries/installations or unrelated accepted
suite. Tests use only supplied synthetic source bytes and in-memory parent records.

Coverage includes exact CRLF/BOM bytes/hash, deterministic metadata and domain-bound
identity, content/rule/version/parent changes, explicit parent version/identity,
wrong rule and stale equal-version changed-content substitution, roots with
unadmitted references, lineage16/excess/reused ancestor version and malformed
parent re-admission, fresh metadata mutation, frozen source and body-free output,
closed format/ownership, exact64KiB/excess/empty/mutable/non-UTF8/NUL/whitespace
refusal, valid supplementary versus rejected surrogate identities and fixed safe
formatted errors. A deliberately unparsed text case verifies no semantic attestation.

Only rule_revision.py, test_rule_revision.py and this proof were authored. No
parser/compilation/YAML engine/backend/API/UI/schema/store, discovery, live data,
network, DB, credential, install, runtime service, execution, Git or shared change
occurred. Main owns independent review, integration and required delivery/CI gates.
Rule editor, persistence, selected evaluator/native backend and full Phase8 product
acceptance remain later releases. Current-round quota control remains Main-owned.

## V2 populated-parent reference re-admission correction

Focused independent review identified a v1 gap: a forged exact-class parent could
contain otherwise populated valid fields but unchecked own parent_version or
parent_identity. Its identity could be computed before those fields were checked
in the lineage walk, allowing raw JSON exceptions or oversized/nested metadata.
The earlier eight-test receipt did not cover this populated-parent path and remains
historical evidence; Main preserved the original freeze.

Every node's local admission now requires optional parent references as a pair:
both None, or a bounded scalar parent version and exactly64lowercase hex identity.
The same local checks run on a supplied parent before its identity can be hashed.
Malformed pair shape/digest uses fixed invalid_parent_reference; malformed version
uses the existing fixed invalid_identity. Root/child/known-lineage checks still
apply afterward, and valid identity computation/format and body projection are
unchanged. No source parser, external lookup or global lineage claim is added.

The new targeted regression populates a forged exact RuleRevision from valid root
fields and supplies partial pairs, nonserializable objects, NaN, deeply nested
metadata, overlong versions/digests, uppercase digest or surrogate versions. It
replaces canonical hashing with a failing sentinel during admission, proving that
each malformed parent is refused with RuleRevisionError before any hash attempt.
Fixed diagnostics have no parser cause/context or synthetic parent-text reflection.

Exactly one changed focused module run with the same installed interpreter/command:
**9tests PASS in0.030s, exit0**, no skips/failures/retries or unrelated suite. The same
three source/test/proof paths are frozen as v2 for independent delta review/Main
delivery. All prior passive/no-execution/no-access/no-shared/Git limits remain.
