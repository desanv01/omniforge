# E5 verified owner session issuance bridge

## Preserved initial author evidence and P2 delta

Initial author freeze: source
`DF0BD6B671505607379612E97E3537B0CFDF76085596E6E6D4EECF83223E17E1`, tests
`53A9EC74E551778A2C9032BE89A159646A4E10E3451CB476263AD7CC36FD8EA1`, proof
`8101030BDA80132326DCF9EFC2021ACD5134FD6F6E5642CDAF1FAE4A83151F23`.
The original18signed-suite history below remains preserved. Independent review
identified a P2 stale-policy window: a binding callback could change current owner
policy after its first observation without changing the registry epoch.

The bounded correction immediately detaches the first exact policy and binding
keys and independently reloads/detaches current policy after the binding call.
All three observations must match the original exact expected owner/binding;
mismatch/refusal retains revoke_all and the fixed authority_rejected outcome.
Both issuance publication and presentation use this same corrected helper.
Lifecycle, clock mapping, deadlines, dependencies and external ports are unchanged.

Initial author status (historical): **DEFAULT OFF / OFFLINE SIGNED COMPOSITION WITH FAKE AUTHORITY PORTS**.
One focused suite passed18tests,0skips. Actual synthetic RS256 verification ran
through the existing CodeExchange and accepted verifier. HTTP, issuer-context,
current owner policy/binding and case-grant sources were fakes. No real persisted
owner adapter, credential store, network or app authentication is established.
The existing lifecycle's decisions explicitly remain authenticated=false.

Only three new files are owned: `oidc_owner_sessions.py`, its contract tests and
this proof. No existing contract, exchange/verifier/lifecycle, dispatcher, app,
provider, configuration, data, schema, dependency, lock or workflow was edited.

## Explicit default-off composition

`OwnerSessionIssuePolicy` contains the already-existing owner policy, exact issuer
subject/client and bounded SessionLimits. Both its enabled flag and the existing
owner policy must be enabled; defaults remain off. Limits reuse the lifecycle's
count1–2, absolute1–300seconds and idle1–min(120,absolute) bounds. There is no
tenant, role, enrollment, owner creation, automatic pairing or scope assignment.

The constructor requires an exact existing CodeExchange instance with matching
issuer/client, two independent explicit current-owner ports and explicit clocks.
`issue_callback` accepts only CodeCallback plus the independent browser binding.
It directly invokes `CodeExchange.exchange`'s existing implementation itself.
Caller-built VerifiedIDTokenFacts, AdapterObservation, raw claims or Boolean input
cannot enter the issuance path; there is no successful verifier callback, proof
flag or facts-acceptance method. The existing transaction consumes its one-use
state and verifies browser/client/issuer/redirect before the actual exchange and
cryptographic verification. Callback failure publishes no capability.

`CurrentOwnerPolicy.load_current()` must independently load current persisted
policy for the one existing owner. `PersistedOwnerBinding.load_current(owner_id)`
must load the exact already-persisted mapping. Outputs must have the exact shipped
types and match owner principal, issuer, opaque subject, expected revision/epoch,
enabled policy and active binding. Both ports are called before the exchange,
after the callback and again before publication. Changes/refusal/malformed output
fail closed and revoke existing registry records. The returned signed facts must
independently match the exact issuer/client/subject and valid issued/expiry times.
These port calls do not prove DB provenance, principal existence or atomic
freshness: concrete persisted adapters still require independent admission.

## Exact process generation and lifecycle verifier

The issuer registry implements the exact PresentedSessionVerifier signature:
`verify_presented(token_digest=..., process_generation=...)`. Before issuing, the
app must attach it once to an exact OwnerSessionLifecycle instance whose verifier
is this registry, owner/binding/limits match and monotonic callable is the same
object. It adopts that actual lifecycle's generated process UUID; a raw caller
UUID/flag cannot establish attachment. Reattachment to a different lifecycle or
changed generation fails. A restarted/new lifecycle cannot resurrect old tokens.

The verifier only returns detached frozen PresentedSessionSnapshot values from
this registry, for a known non-revoked digest and the exact attached generation.
It checks current policy/binding and clocks on every presentation, then rechecks
the authoritative record/revocation epoch after those ports. No cached-authority
fallback exists. A scope/grant is never inferred by registry verification.

The lifecycle still owns its existing fresh per-case grant/binding port, scope,
idle timer and authenticated=false decision. The registry's snapshot retains its
initial last_seen timestamp; merely probing the verifier cannot slide idle time.
The attached lifecycle advances idle only after its own fresh grant admission.
Its idle/revocation tombstones remain effective because another lifecycle cannot
reuse the registry generation. Snapshot verification alone is not authorization.

One availability limit is explicit: the existing lifecycle may retain a cache
slot longer than an ID-token-limited registry record if its configured absolute
limit is longer than that token. That can cause safe capacity denial, not grant
extension. This slice does not edit the lifecycle to reclaim such slots early.

## Time, opaque custody and terminal state

Defaults use real `time.monotonic` and UTC `time.time`, sampled explicitly. The
registry calibrates one fixed UTC-minus-monotonic offset using the earlier
monotonic sample, conservatively mapping token times into lifecycle timestamps.
Samples must be finite/bounded/nondecreasing, take no more than1second, and stay
within1second of the original domain offset. Clock regression/domain shifts
revoke registry records and fail closed; no deadline is recalibrated/extended.
Clock recovery/reconfiguration may require a fresh process; no silent renewal.

The session's issued_at is the exact returned token iat mapped into the monotonic
domain, not the callback completion time. Its UTC deadline is
`min(token_exp, token_iat + configured_absolute_seconds)`, with the corresponding
fixed monotonic deadline. Both domains must still be live before publication and
on every verification. Older tokens that would map before monotonic zero, future
issued values or expired/local-age-exhausted grants are refused rather than
clamped into a longer grant. Idle denial remains an additional lifecycle gate.

Successful issuance makes a fresh32-byte OS-CSPRNG presentation in canonical
base64url and a new UUID. Only its SHA256 digest and bounded nonsecret session
snapshot/time/revocation fields enter the registry. The raw presentation is
returned once in a redacted frozen IssuedOwnerSession; no raw bearer, ID/access/
refresh token, nonce or verifier is saved in registry records. Digest/UUID
collisions fail without replacement/retry. Python immutable temporary copies
cannot be securely zeroed; no logging/serialization/export helper is provided.

At most one issuance is in flight, and at most the configured1–2 records exist.
Concurrent/reentrant issuance fails busy before invoking an exchange. No external
exchange/owner/clock port runs under the final publication lock. The pending
reservation is cleared in finally on every outcome. An internal epoch plus the
latest immutable record prevent reentrant logout/revoke/authority failure from
being overwritten by a pre-callback snapshot. Revoked tombstones occupy capacity
until their original expiry; expiry may reclaim a bounded slot for a separately
verified callback, never refresh an old grant.

`logout` explicitly marks a known digest revoked and asks the attached lifecycle
to revoke its tracked presentation. `revoke_all` invalidates all registry records
and pending issuance epochs. Registry denial remains authoritative even if a
lifecycle record has not yet been tracked: every lifecycle admission consults the
verifier. Issuance/replay failure alone publishes nothing; a failed login does
not automatically revoke unrelated still-valid sessions. Current authority/clock
failure does revoke registry records. Process exit loses the entire registry.

## Admitted optional environment and actual focused evidence

Main named an existing admitted private optional-package target; no install was
performed. The old proof was read for its isolation/origin/audit pattern, not
rewritten or executed. Read-only preflight f44824 confirmed actual Windows AMD64
CPython3.11.15, exact joserfc1.8.0/cryptography51.0.0/cffi2.1.1/pycparser3.12 and
each distribution/module origin inside that explicit target. The focused runner
repeated these prerequisites and additionally checked the native cffi module
origin. The interpreter ran with `-I -S -B`: isolated, no site import, no bytecode;
only the exact optional target and sibling source were added as project paths.
No ambient site packages or environment configuration were used.

An audit hook denied socket.connect, socket.bind, subprocess.Popen, os.system and
os.posix_spawn before optional imports/tests. There was no listener/network or
child process, browser, DB/service, actual issuer/account/provider credential,
secret-store access, WSL or Git. Synthetic keys/codes/client-secret wrappers and
session presentations stayed in memory; no certificate/key/credential file or
runtime directory was created. The synthetic signer was generated by real
joserfc RSA2048 and released after its class; no successful crypto result was
mocked. Fake HTTP signed the production transaction's nonce with that signer.

One focused invocation452dbe, exit0: **18 passed in0.712seconds,0skips**.
The module's strict `--require-signed` runner requires exact optional metadata,
exact18count and zero skipped/failed/error tests. Ordinary dependency-free CI can
run3inert tests and explicitly skip15genuine cases; that is not signed composition
acceptance. This delivery's strict run executed every case, with actual signing
and accepted-verifier signature verification/refusal where applicable.

Coverage: disabled before ports; caller facts/claims/Boolean/observation refusal;
single exact lifecycle/generation/clock attachment; real signed callback to
digest-only registry and lifecycle authenticated=false; replay; signed foreign
subject/issuer/client refusal; tampered real-signature refusal; independent
current policy/binding mismatch and post-callback revocation; reentrant revoke
and bounded busy issuance; exact iat/exp/local deadline; logout/tombstone capacity
and expiry reclamation; generation/current binding checks on presentation;
lifecycle idle and denied fresh grant; clock regression/domain change; entropy
collision preserving the existing record; reentrant current-port logout without
record resurrection. No other suite or unchanged retry was run.

## Handoff and remaining actual gates

Main owns independent source review, exact integration/CI and all later runtime
release. No dispatcher, route/cookie or default backend authenticator is wired.
App/default SSO remains disabled, existing local fallback unchanged. Actual
browser callback/session cookie/CSRF handling, qualified issuer/HTTP/TLS/key and
client-secret custody adapters, and concrete independent current persisted owner
policy/binding sources still need admission and proof. The configured pure ports
must be app-owned, never built from headers, user claims or caller proof flags.

The signed test proves this offline cryptographic composition, not the faked
ports' persistence/network authority. Main must prove those adapters against one
already-existing owner, binding/grant revocation and exact clocks/process restart,
logout/recovery/direct-backend isolation before any mounted session can authorize
an action. There is no user/owner auto-provisioning, role/tenant mapping or silent
token refresh. All owned checks finished synchronously; no runtime handles remain.

## P2 corrected focused evidence and freeze

Exactly one affected strict offline module rerun, capture455170, exit0:
**20 passed in0.695seconds,0skips**. It used the same prior admitted optional
target and `-I -S -B` CPython3.11.15 Windows AMD64, rechecking all four exact
distribution/module origins and native cffi origin. The same audit hook denied
socket connect/bind, child/system/spawn operations before imports. No install,
real issuer/network, credential store, route/config/DB, WSL or Git occurred.

Two additional signed-composition methods each exercise disabling and revising
the current owner policy from inside the unchanged-binding port. The publication
regression first issues one known capability, then changes owner policy on the
final third binding observation of a second actual signed callback. It requires
authority_rejected, no second registry entry, terminal revocation of the known
entry and no known snapshot even after restoring policy. The presentation
regression changes policy during a known presentation's binding observation and
requires no returned snapshot and the same terminal revocation after restoration.

The current strict runner requires20tests/0skips, with3inert and17genuine optional
cases; the original18count,0.712second author run and old freeze above remain
historical evidence. Successful cryptography is still actual accepted-verifier
execution over synthetic signed tokens; HTTP/current persisted-authority sources
remain fakes, with all original app/lifecycle authenticated=false limits intact.
No unrelated check was broadened or repeated. All owned operations settled;
Main retains independent delta review/integration and any later actual mounting.
