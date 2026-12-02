# Explicit personal owner identity snapshot contract

Status: source-only primitives implemented; 14 focused fake-port tests passed.
Independent review and Main delivery/CI remain pending. No SSO configuration,
authentication or runtime capability is enabled.

The initial proposed external identity profile is Pocket ID for one personal
owner, but this pure module imports no provider SDK and implements no OIDC/JWT/
JOSE verifier. It compares bounded snapshots only. It does not prove that a local
principal exists, an upstream subject is authenticated, or snapshots are current
in a database. There is no session, account creation, pairing or grant mutation.

## Interface and fixed boundary

New `services.api.identity.contracts` defines frozen, slotted, redacted DTOs:

- `OwnerIdentityPolicy(owner_principal_id, issuer, expected_revision=1,
  expected_epoch=0, enabled=False)`: pins the existing owner expected by the
  application. Disabled is the default; disabled evaluation never invokes a port.
- `OwnerBindingSnapshot(owner_principal_id, issuer, subject, revision=1,
  epoch=0, state='active')`: one supplied mapping snapshot; state is active or
  revoked. A constructor is not persistence, enrollment or proof of existence.
  Even an active snapshot cannot override the disabled policy default.
- `AdapterObservation(owner_principal_id, issuer, subject, binding_revision=1,
  binding_epoch=0)`: an observation claimed by an injected adapter. It has no
  caller-supplied verified flag and is not itself proof of token verification.
- `OwnerObservationPort.observe_owner_identity()`: explicit trusted in-process
  application adapter boundary, called once at most. Future adapter ownership
  must include actual upstream verification and fresh persisted local owner/
  mapping loading. Do not bind this port to headers, model output or claim JSON.
- `assess_owner_binding(policy, binding, observation_port=...) -> BindingDecision`:
  snapshot comparison only. It returns no principal, cookie, access token, grant
  or authentication capability.

The application's existing-owner UUID must be a nonzero UUID object. Revision
is strict integer1..2147483647; epoch is strict integer0..9223372036854775807.
Booleans are not integers here. Issuer is at most512 visible ASCII characters,
HTTPS with lowercase ASCII host and optional valid port/path. Userinfo, query,
fragment, percent escapes, backslashes and dot path segments are rejected. It is
a deliberately bounded subset of possible issuer URLs, not discovery or a URL
normalizer. Matching compares the original issuer string exactly, including path
and trailing slash. No network/DNS request occurs.

Subject is an opaque, case-sensitive string of1..255 visible non-whitespace ASCII
characters. It need not be a UUID, email or username. No email/group/tenant/role
lookup, alias normalization or identity inference is provided. A future adapter
whose subject/issuer lies outside these bounds must report an explicit contract
gap, not silently rewrite it.

Mapping must match the pinned owner/issuer/revision/epoch, be active, and then
match all five observation fields exactly. Absent mapping, foreign owner, changed
issuer/subject, old revision/epoch, revoked state, malformed data or unavailable/
throwing adapter fails closed. Primitive snapshots detect mutation of frozen
inputs during the callback. No retry or fallback is attempted.

## A matching decision is still unverified

`BindingDecision.metadata()` emits only fixed schema/status/reason/provenance
fields, never raw issuer/subject/owner identity or exception details. Status is
disabled, rejected or candidate. Matching reason is
`snapshot_match_requires_verification`; **every** result has
`authenticated=false`, `provenance='unverified'` and
`requires_trusted_adapter=true`. A raw claim, `verified=true`, Boolean port result
or policy enabled flag cannot turn a result into authentication.

These are deliberately snapshot-admission primitives. Current database existence,
monotonic revision/epoch persistence, atomic pairing, signature/issuer/audience/
nonce/PKCE checks, current grant/session checks and actual revocation are future
adapter/backend work. If a caller supplies mutually consistent stale snapshots,
this layer cannot detect that persistence is newer. It can reject stale data only
against the supplied expected policy revision/epoch; applications must freshly
load those expectations at the real action boundary.

All DTO repr/str forms are redacted; malformed decision reasons become fixed
rejection metadata. Underlying objects remain introspectable, and generic dataclass
serialization/debug-local dumps are not a redaction boundary. Use metadata() for
decision reporting and never log upstream tokens or raw identity observations.
No upstream token is a field in these contracts.

## Actual focused evidence

Executed once in the sibling rebuild using the existing CPython3.11 environment,
without installs or runtime changes:

```text
python -B -m unittest discover -s tests/contracts/identity -p test_owner_identity_binding.py -v
```

Result: 14 tests passed in0.076seconds, exit zero. Coverage: disabled default/no
port; matching unverified candidate; unpaired/revoked rejection; foreign/stale
mapping; revision/epoch increase; exact opaque subject and issuer slash; raw
claims/email/groups/headers/Boolean verified flag refusal; unavailable/error/
interrupt port with one call and fixed result; malformed bounds; restricted issuer
shape; mutation across callback; frozen/redacted DTOs and fresh fixed metadata;
non-UUID opaque subject; comparison under network/config-read guards. Import
safety also follows inspection: only stdlib definitions, no SDK/store/engine/
config/session initialization. All observations are fakes with synthetic identities.

No failure/correction/retest, broader suite, verifier, real issuer discovery,
authentication, account, credential/config read, application/migration/lock change,
database/session persistence, installation, WSL, Git or provider contact occurred.
The module is not wired into shipped bearer auth, grants, provider authority,
streams or routes, so their current behavior is unchanged. This delivery does
not close any actual SSO/logout/recovery/direct-backend-isolation gate.

Exact scope is the new identity package __init__.py/contracts.py, the new focused
test, and this proof. Main owns registration, independent review, integration and
required CI before further backend adapter work is assigned.
