# Migration credential re-entry inventory

Status: implemented; 12 focused synthetic tests passed. Independent review and
Main integration/CI remain pending. This is a pure metadata inventory, not key
migration, credential recovery or executed enrollment.

## Input and output

`adapters.secrets.reentry_inventory.build_inventory(profiles, schema_version=1)`
accepts only a tuple of at most 1024 exact `ProfileMetadata` instances. Each holds
nonzero UUID case/profile identities, strict expected revision between 1 and
2147483646, a closed endpoint selection (the shipped profile contract's `ENDPOINT`
or `unsupported`) and an optional shipped `CredentialRef` identifying the expected
reference. It accepts no legacy dump, free-form settings, labels, model strings,
custom endpoints/URLs, configured paths, raw secret value, bytes or ciphertext.
Unknown providers must be projected upstream to the closed `unsupported` sentinel;
never pass their raw configuration through this interface.

Existing contracts are reused: CredentialRef validates canonical UUID4 references
in its production/test namespaces; ENDPOINT and the update-revision upper bound
follow the delivered provider-profile contract. Test references are retained as
expectations but always classified unsupported. An absent expected reference still
requires fresh re-entry; it does not establish that a legacy key exists or is lost.

The returned frozen inventory retains detached, validated expected references and
exact case/profile/revision identities in memory. This supports reconciliation;
it is not authority to access or overwrite those targets. Its `metadata()` method
is the redacted export boundary: deterministic case/profile ordering, fresh JSON
data, exact IDs/revision, and SHA256 of the canonical reference string (or null).
Raw references, paths and arbitrary supplied text are omitted. The digest hashes
an identifier, never a key; it is not encryption, anonymization or authentication.
Output statuses and reasons are closed:

| Status | Reason |
|---|---|
| reentry_required | fresh_enrollment_required |
| unsupported | provider_unsupported |
| unsupported | test_reference_unsupported |

Exact repeated profiles raise `duplicate_profile`; any case/revision/reference/
provider disagreement for one profile ID raises `profile_conflict`. Sharing one
expected reference across distinct profiles raises `reference_conflict`, including
cross-case sharing. Conflicts abort the inventory rather than fabricating a clean
re-entry plan or choosing a winner. All errors use fixed codes/messages without
raw inputs, identity strings, values or exception details.

Validation copies UUID/reference primitives to detach caller-owned mutable aliases.
Exports revalidate frozen metadata, return new containers, and cannot accept a
caller-supplied configured/recovered/success status. No reported entry is configured,
recovered, ready or active. `complete` is always false, including empty input:
supplied absence is not evidence of exhaustive legacy credential coverage.

## No I/O or credential action

There is no CLI, file/environment/configuration read, store construction or
enumeration/get/put/delete, key import/decryption, reference generation, hidden
input, database mutation, provider call or fallback. Only explicitly supplied
nonsecret profile metadata is evaluated. The helper does not discover profiles
or search historical artifacts. Existing secret/provider implementations remain
unchanged.

Future authorized re-entry must use the accepted current-principal/profile binding
sequence, internally generate a fresh reference and append a profile revision.
An inventory's expected reference must never be treated as a caller-selected
enrollment destination or grant. Historical fingerprints are for reconciliation
only. There is no actual enrollment or cross-account/cross-machine recovery proof.

The narrow input contract cannot prove that an upstream caller has exhaustively
projected all legacy profiles or honestly labeled nonsecret metadata. Input
objects/internal references remain introspectable; use the provided metadata()
export, not generic dataclass serialization or diagnostic-local dumps. Identifiers
and fingerprints may themselves be sensitive project metadata; this is not a
public disclosure/authorization policy.

## Actual focused evidence

Executed once from the sibling rebuild with the existing CPython 3.11.15
environment; no installation, service start or Git operation:

```text
python -B -m unittest discover -s tests/contracts/secrets -p test_reentry_inventory.py -v
```

Result: 12 tests passed in 0.212 seconds, exit zero. Tests exercise identity/ref
preservation, reference omission/fingerprinting, absent reference, unsupported
provider/test namespace, duplicate/conflicting profiles, shared refs, rejected
legacy secret/ciphertext/path/extra metadata, strict UUID/revision/container/version,
empty and maximum/over-limit inventories, deterministic fresh output, caller-ref
mutation isolation and safe malformed-reference/output mutation rejection. One
guarded test forbids new refs, OS store construction, config reads, input and
enrollment while building/exporting an inventory. All references/IDs are newly
generated synthetic metadata; no real key or existing credential was read.

No test failure/correction/retry or broader accepted suite occurred. This proves
only bounded supplied-metadata behavior. Actual legacy profile collection,
credential availability, persisted mapping, human re-entry and complete Phase12
reconciliation remain separate unexecuted gates.
