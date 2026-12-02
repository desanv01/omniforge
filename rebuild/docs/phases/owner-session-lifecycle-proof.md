# Offline personal owner presented-session lifecycle

Status: initial 18 fake-port tests passed; a review correction and four focused
tests passed afterward. Independent delta review and Main integration/CI pending.
Default policy is disabled. No login, issuer, application
authenticator or actual SSO capability is enabled by this module.

## Exact missing boundary and chosen scope

The shipped owner-binding contract deliberately produces only unverified metadata
candidates. There is no accepted app-side verified-identity/session issuance seam
yet. This delivery therefore implements the assigned narrower alternative:
**presented-session verification/invalidation with typed ports**, not issuance.
`OwnerSessionLifecycle` has no issue/login/create-session function and no default
verifier. It never converts an E5 candidate, raw claim or Boolean into login.

Even a successful fake-port comparison reports `authenticated=false`, status
`matched`, reason `ports_matched_requires_adapter_proof`, and provenance
`unverified adapters; presented-session seam only`. It returns no principal,
grant, cookie or bearer. This result cannot be mounted as existing backend auth.
It records matching conditions, not actual cryptographic or database evidence.

## Bounded data and two independent port contracts

Construction requires the existing `OwnerIdentityPolicy` and
`OwnerBindingSnapshot`, an explicit `PresentedSessionVerifier`, and an explicit
`CurrentSessionAuthority`. It reuses the exact merged contract's identity and
primitive validators. Owner UUID, exact issuer/opaque subject, revision and epoch
must match; snapshots are copied to immutable primitive tuples. The default
`OwnerIdentityPolicy.enabled=False` bypasses all ports. A revoked binding denies.

`SessionLimits` bounds tracked records to1–2, absolute TTL to1–300seconds and idle
TTL to1–120seconds, no larger than the absolute limit. Defaults are2/300/120.
Strict integer limits exclude Booleans. No runtime config is loaded.

The caller presents a canonical43-character base64url representation of32bytes.
This is only an opaque presentation format, not evidence of random issuance.
The module stores/forwards its SHA256 digest, never the raw presentation:

1. `verify_presented(token_digest=..., process_generation=...)` must return exact
   `PresentedSessionSnapshot` or None. The future trusted verifier must authenticate
   an **already issued**, process-owned session and never invent/refresh/reissue
   it because an arbitrary digest was supplied. Output pins session UUID, digest,
   process generation, owner/issuer/subject/revision/epoch, monotonic issued/last
   activity timestamps. Raw claims, caller verified flags, the unverified E5 DTOs,
   Booleans and malformed/foreign/old-generation snapshots fail closed.
2. `load_current(session=..., scope=...)` must separately return exact
   `FreshSessionAuthority`: the same complete session identity, exact case UUID
   plus closed read/write/stream operation, active/revoked binding state and
   allowed/denied current grant state. A real adapter must freshly load persisted
   existing owner/binding/epoch and current case grant. None/errors/raw Boolean/
   wrong scope fail closed; no cached positive decision substitutes for this port.

These Python types document in-process trust contracts; constructors do not prove
that a port performed verification or current DB reads. Both ports must be bound
by trusted application code, never HTTP/model input. A malicious or stale trusted
port can manufacture internally consistent snapshots; this seam cannot detect
that. Actual adapters and upstream revocation remain unimplemented and unproved.

## Process state, TTL and invalidation

Each instance creates a fresh random generation with no restoration input. Old
generation snapshots fail in a new instance. Records are digest-indexed and
detached; callback-owned UUID/DTO mutations cannot silently change retained state.
Returned decisions/count snapshots contain no token/digest/subject/issuer values;
repr/str of session DTOs, internal records and lifecycle object are redacted.

Successful checks update only local idle activity. They never extend original
issuance/absolute expiry. Checks at exact expiry boundaries deny. Revocation,
idle expiry or binding identity/epoch changes keep a blocked record until its
original absolute TTL ends, preventing an old positive port response from reviving
it. Such tombstones count toward the fixed capacity; new sessions cannot evict
them or live sessions. Grant denial/outage does not extend idle TTL. Admission
into the tracking cache after verifier output may occupy a slot even when the
fresh grant later denies; capacity trades availability for bounded state.

`revoke(presented)` only invalidates a known tracked presentation, without network,
store lookup or default authentication. Unknown or malformed presentations return
false and cannot grow tombstones. It is not a global issuer revocation endpoint;
future issuance must own its original registry and unknown-session logout rules.
Absolute-expired entries can be discarded because their original verifier
snapshots still expire. The future issuer/verifier must never reissue an old
presentation with new timestamps or generation to bypass that assumption.

An RLock serializes this instance's local state. Reentrant revocation during a
port callback is checked before idle refresh, avoiding revival from a stale cached
record. Time is checked again after both callbacks; nonfinite/backward clocks
deny. This is not a hard timeout or cancellation supervisor: a blocking port can
hold the lock, and another thread's revoke waits for the in-flight check. The
trusted ports need their own bounded execution before any mounting. A revocation
does not undo an action already admitted or an upstream request already sent.

No positive-port cache bypass, automatic retry, silent renewal, JIT mapping,
grant creation, permanent browser bearer, token logging, refresh token, JWT/JOSE,
cookie, DB/session persistence, provider/settings/app/schema integration or
fallback authentication is implemented. Raw input strings/exception locals remain
subject to Python memory/introspection limits; normal metadata/repr is not a
whole-process erasure guarantee.

## Actual focused verification

Executed once with the existing CPython3.11 environment, no installation:

```text
python -B -m unittest discover -s tests/contracts/identity -p test_owner_session_lifecycle.py -v
```

Result:18 tests passed in0.031seconds, exit zero. All presentations, snapshots,
clock and both ports are synthetic/injected. Coverage includes disabled/default
and matched-but-unauthenticated results; rejected E5 candidates/raw claims/Booleans;
malformed/unknown presentations; restart loss; exact owner/binding/digest tuple;
count/tombstone limits; idle and absolute boundaries; no absolute extension;
grant denial without idle refresh; local/binding/epoch revocation; port failures
without retry/cached allow; scope mismatch; reentrant revocation; callback time
overrun; clock/limit validation; detached/redacted output and no network/config.

No test failure/retry or broader accepted suite was run. The merged dependency
contracts.py matched the sibling SHA256
`33D0790E046F8BC5F98D3FF0301DB9A5265C907FD26F99963022F7707D79E42C`.
No existing identity contract or other shared file changed. Only sessions.py,
its focused test and this proof are new.

Remaining gates: trusted verified owner/issuance implementation, session-aware
backend and stream authority integration, durable pairing/revocation policy,
reviewed cookie/CSRF and direct-backend isolation, actual IdP/logout/recovery proof.
No real issuer discovery, external authentication, credentials/accounts, config,
DB/network/store, runtime, install, WSL or Git operation occurred here.

## Independent review F1 — first-admission verifier reentry

The initial snapshot had a lifecycle gap: the outer check remembered an absent
record before invoking the verifier. A same-digest nested check could admit and
then revoke a record; the outer check could overwrite that terminal tombstone
using its stale pre-callback absence. The original18-pass evidence above did not
cover that callback sequence and is retained as pre-correction evidence only.

Correction: after the verifier and time validation, reread the authoritative
record before any binding-dependent mutation or insertion. If it is now revoked,
idle-expired or expired, preserve its original key/timestamps and deny. Otherwise
use that current record for existing-key/issuance-time validation and capacity
admission. No issuance, authority fallback, TTL extension or tombstone eviction was
added; the post-freshness authoritative recheck is unchanged.

The new deterministic regression starts with no tracked record, invokes a nested
same-presentation check from the verifier, observes its admission, revokes it,
then returns the original verifier snapshot to the outer check. It requires outer
denial, one retained blocked record, no outer freshness call and denial on the
next check without another verifier invocation.

Only four relevant fake tests ran after correction: the new first-admission
verifier/nested-check/revoke regression, existing freshness reentrant revocation,
count/tombstone bounds, and normal matched/disabled behavior. Result:4passed,
0.010seconds, exit zero, once. The expanded19-test suite was not rerun locally.
No real auth, credentials, app/DB/runtime or shared-source change occurred. Exact
corrected three-file hashes are reported to Main for independent delta review.
