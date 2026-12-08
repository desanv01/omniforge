# E5 local-owner recovery receipt boundary

## P2 request-mutation correction baseline

Initial source/test/proof SHA256 before this bounded correction:
`8C97688293DB34E4E00A102C4FA3363BC8F80F8DAB0326AE4514E56739502477`,
`FF6E02EE3DBA4D2259238C4BA2F25524A65FA613B0104DCB9829E2345A6A1AD8`,
`EF39698B71A5913150885F506264B039383D6D20685F9690CFD16EFC5D0A676B`.
Independent review found that mutating the detached verifier argument could also
mutate the request used as the acceptance expectation. The candidate now captures
the exact immutable primitive request key and UTC lifetime scalars before any
verifier exposure, clones the argument's UUID objects, and compares both the
post-callback argument and returned receipt against those private originals.
Lifetimes never use verifier-mutable argument fields as their expected bounds.
All other receipt/clock/replay/terminal/unverified semantics are retained.

Status: **DEFAULT OFF / OFFLINE FAKE-PORT EVIDENCE ONLY**. E5.2 actual recovery
acceptance remains open. This implements scoped one-use receipt consumption and
monotonic local-session invalidation; it does not authenticate a real operator,
change an owner binding, recover credentials or issue a session/login.

## Approved scope and existing separation

The current8December AGENTS control is ACTIVE with the prior quota guard expired;
Main alone owns canonical state, integration and heartbeat. The approved checklist
E5 row at analysis/coordination/MASTER_CHECKLIST.md requires actual logout/revoke/
recovery and direct-backend proof. It is not satisfied by this unit slice.

Only new `services/api/identity/owner_recovery.py`, its contract test and this proof
are owned. Existing owner/session/credential contracts and version validators are
reused read-only. No repository, migration, schema, dependency, credential store,
dispatcher, route or existing state was modified. The shipped owner-binding writer
deliberately cannot resurrect revoked state; this boundary never invokes it or
weakens that rule.

## Exact receipt and current-authority boundary

`OwnerRecoveryPolicy` explicitly pins one existing OwnerIdentityPolicy and
OwnerBindingSnapshot plus client ID, count1–16(default4), TTL1–120seconds
(default120) and enabled=False. Owner principal, exact issuer/subject/revision/
epoch must agree. Recovery can be prepared while the upstream identity policy is
disabled or its binding is revoked; contradictory revoked+enabled state is
refused. This does not reactivate either state.

An exact local OwnerSessionIssuer is required only for its existing revoke_all
implementation. Principal/issuer/client/subject must match the configured recovery
scope, and its session authority revision/epoch cannot be newer than the recovery
scope. A current recovery request may invalidate older sessions of that same
owner/client, but an old receipt cannot authorize a newer authority version.
Different issuer/client/subject registries are unsupported, even for one principal.
No credential source or issuer/exchange callback is invoked by recovery.

`begin()` returns a frozen redacted RecoveryRequest with fresh UUID request and
process generation, exact owner/issuer/subject/client/revision/epoch, bounded UTC
times and the sole purpose prepare_local_owner_recovery. This request is not
authorization. No target credentials, subject replacement, tenant/role or issuance
action can be supplied. No repository writer or transition execution port exists.

`consume(request_id, presentation=...)` accepts a canonical opaque32-byte
base64url receipt presentation, not a receipt DTO, Boolean, header or raw claim.
The representation is transient; only its SHA256 digest/opaque receipt UUID are
retained. It reserves the request before any verifier callback. Same-request
concurrent/reentrant consumption and duplicate receipt digest/ID across retained
requests cannot produce a second consumed transition candidate.

The **missing reviewed LocalRecoveryVerifier** port must independently authenticate
the local OS/app operator, authorize this exact purpose/scope, verify its receipt
and atomically consume it. It receives a detached exact request and private
presentation. A LocalRecoveryReceipt DTO returned from that trusted adapter must
match request ID/process generation/owner/issuer/subject/client/revision/epoch/
purpose and digest, have a nonzero UUID and UTC issuance/expiry wholly within the
request lifetime. A constructed DTO itself proves no local authentication. The
pure layer cannot establish this port's provenance or OS verification; every
decision reports authenticated=false, authorization_granted=false and unverified
ports, requiring the reviewed local authenticator and transition adapter.

Current policy and persisted binding are independently read through the existing
port shapes. Each check detaches policy, then binding, then re-reads exact policy
after that potentially reentrant binding callback. Both versions/states/enabled
values must still equal the configured scope before verification, after it and
after session invalidation. Changed/unavailable/malformed authority refuses the
transition. There is no authority-cache fallback or caller verification flag.

## Terminal transitions, session safety and audit limits

The request flow is pending -> verifying -> consumed, cancelled, failed or
expired. Only successful receipt/current-state checks can call the existing
OwnerSessionIssuer.revoke_all. There is no inverse operation or session creation,
token refresh, enabled-state change or binding update. Revoked session records
remain revoked even if recovery later fails or the owner snapshots are restored.

Cancellation before verification avoids verifier access. Reentrant cancellation
during verification is terminal and prevents later invalidation/publication.
The external verifier may already have spent its receipt; there is no refund or
retry. If cancellation/expiry/failure happens after invalidation has completed,
that effect is retained and reported; sessions are never restored as rollback.
Invalidation exception has a distinct fixed failed outcome, with no claimed
successful effect. Actual persisted transitions require another reviewed adapter
and independent consent/CAS/audit design; consumed here means only a spent receipt
and a transition candidate, not an executable grant.

`audit(request_id)` returns detached redacted closed transition decisions: pending,
verification and terminal outcome, with at most one extra late invalidation-effect
settlement event (at most4events/request). Reasons and effect flags are closed;
private presentation, exception message or raw authenticator details never enter
them. Replays report refusal without appending an unbounded event stream. This
bounded process-local ledger is not a durable operator/security audit trail.

Dual UTC/monotonic deadlines reject completion at exact expiry, nonfinite values
and backward time. Late receipt expiry cannot exceed its request. Clock failure
terminally fails pending/verifying records. Terminal records occupy bounded slots
until expiry; inflight callbacks retain their slots even after cancellation/
expiry until they return, preventing reentrant pruning/resurrection. All calls
are synchronous: this source does not forcibly interrupt a blocking OS port.
The eventual authenticator must own prompt cancellation/deadline and settlement.

Expired terminal slots can be pruned on a new begin. Old request IDs/generations
and receipt lifetime remain unusable; restart loses this ledger and creates a
different generation. Actual replay custody across verifier persistence/restart
must be implemented by its atomic verify-and-consume port, not inferred from this
memory cache. No durable receipt or authenticator has been implemented here.

## Actual focused verification

One focused invocation0dc6cb under the existing core Python, using `-I -S -B`,
explicit sibling source only and no optional package/site installation:

```text
python -m unittest tests.contracts.identity.test_owner_recovery -v
18 tests passed in0.058seconds; exit0
```

The isolated launcher installed an audit denial for socket.connect, socket.bind,
subprocess.Popen, os.system and os.posix_spawn before loading the module. No
network/listener/process, OS authentication, real credentials/secrets, provider,
browser/config/DB/runtime service, install, WSL or Git operation occurred. No prior
suite was rerun and there was no test failure/retry in this slice.

Tests use fake local receipt verification, clocks and current-owner readers.
The exact shipped registry/lifecycle objects are used for invalidation. A small
registry record is explicitly seeded as an **unverified synthetic storage
fixture**, not by issuing or fabricating accepted cryptographic login authority.
The checks prove it cannot be revived after invalidation; they do not prove a
real session or local authentication event. Mock issuer/credential/HTTP ports
are asserted untouched. No signing/crypto optional dependency is needed.

Coverage: off before clock/auth/credential ports; exact scope and malformed typed
input refusal; request/receipt lifetime; same-request/digest/receipt-ID replay;
capacity and tombstones; cancellation before/during verifier; duplicate reentry;
current-policy change during binding and verifier failure; failure after
invalidation retaining terminal revocation; invalidation failure audit; backward
clock and expired inflight pruning; revoked binding remaining revoked; redaction,
bounded audit and cross-client configuration refusal. All decisions remain
unauthenticated and require separate actual adapters.

## Handoff and remaining integration dependencies

Main retains independent review, exact delivery/CI and any actual release. Before
mounting recovery, a named owner must supply a reviewed locally independent
authenticator/receipt source with protected custody, atomic spend/replay storage,
exact process/request/owner/client/version binding, cancellation and OS identity
evidence. This must stay independent of compromised upstream SSO and model-provider
credentials; no provider key or stale bearer may stand in for local authorization.

A separately authorized persisted recovery adapter must define consent, versioned
CAS, terminal-revoke policy, audit and failure/uncertain-write settlement before
any actual transition. The existing revoked-state writer cannot be silently
repurposed. Issuance remains the separate reviewed exchange/session path with
current policy/binding/grant checks; no recovery result DTO can be accepted as a
login or capability. Real existing-owner/current-state/OS receipt, restart,
cancellation, logout/revocation and direct-backend bypass proof remain pending.

All focused operations completed synchronously. No owned runtime handles remain.

## P2 corrected focused evidence

Exactly one affected offline module invocation5479e8, exit0:
**19 passed in0.053seconds**. It used the same isolated `-I -S -B` core Python,
explicit sibling source and socket/bind/child/system/spawn audit denial. The
original18-test result above is retained as initial author history.

The added method mutates the actual verifier argument using object.__setattr__,
then returns a receipt that refers to that same altered object. Its three cases
replace the owner principal, replace the client and extend the UTC deadline.
Each requires fixed failed/invalid_receipt, zero calls to revoke_all, unchanged
registry epoch, an existing synthetic record still uninvalidated and terminal
receipt refusal on retry. Normal consumption and prior dual-clock/cancellation/
replay/non-revival/unverified-state checks remain in the same passing module.

No actual OS authenticator, secret/credential, listener/network, runtime service,
DB/config/route, install, WSL or Git operation occurred. Only these same three
owned files changed. All operations settled; Main owns independent delta review
and subsequent integration/release. Actual local-authenticator, durable atomic
receipt custody and persisted recovery transition/issuance dependencies remain
open, and the boundary stays default-off.
