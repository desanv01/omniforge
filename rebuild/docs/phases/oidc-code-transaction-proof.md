# E5 one-use authorization-code transaction preparation

Status: **OFFLINE SOURCE / SYNTHETIC TESTS ONLY**. Fourteen focused tests passed.
Default disabled. This is process-local request correlation and private exchange
input preparation, not a login, token exchange, verified identity or session.
PR162's accepted verifier is read-only dependency context; it is not called here.

## Contract and limits

Only three new files are owned by this slice: `oidc_code_transaction.py`, its
focused test and this proof. Existing Settings has database/artifact/import
configuration but no OIDC fields. It was read, not loaded or extended. The seam
uses a separate explicit `CodeTransactionPolicy`, reusing the shipped `_issuer`,
`_integer` and fixed `_Redacted` contracts. No shared file or dependency changes.

`CodeTransactions(policy, clock=...)` defaults to disabled through its policy;
the default clock is stdlib monotonic time. The policy pins one exact issuer,
client ID and redirect URI, with TTL1–300seconds (default120), count1–16
(default4). Issuer validation is the existing strict HTTPS profile. Redirects are
a deliberately narrow subset: HTTPS using that same strict authority profile,
or explicit `http://127.0.0.1:<port>/<path>`; ASCII path only, no query/fragment,
userinfo, encoding, dot segments, dynamic port substitution or normalization.
Client ID is visible ASCII1–128characters. Unsupported deployment shapes require
a separately reviewed policy change; this preparation selects no real address.

`begin(browser_binding=...)` requires a separate app-established pre-auth browser
binding of32–64bytes, stores only its SHA256 digest and returns a redacted frozen
`AuthorizationRequest` for the trusted request builder. State, nonce and verifier
each come from independent stdlib `secrets.token_bytes(32)` draws, encoded as
43-character unpadded base64url. No caller RNG/proof input is accepted. Malformed
randomness, duplicate draws or a state collision with a current reservation fail
without overwriting it. State is stored only as a digest. The verifier stays in
the process until consumption/expiry/invalidation. The nonce necessarily appears
in the authorization request; it is protocol correlation data, not a local
principal or reusable browser bearer. All DTOs and store/error displays redact
their private fields. No serialization or logging helper is provided.

The challenge is SHA256 of the ASCII verifier, base64url without padding, with
fixed S256, response_type=code and scope=openid. This implements PKCE's prescribed
derivation, not cryptographic signature verification. [RFC7636 §4](https://www.rfc-editor.org/rfc/rfc7636.html#section-4).
The nonce must later be compared against the cryptographically verified ID token
by the trusted exchange/verifier adapter. [OpenID Core nonce definition](https://openid.net/specs/openid-connect-core-1_0.html#IDToken).

`consume(CodeCallback(...), browser_binding=...)` requires a canonical state and
an explicit bounded code (visible ASCII1–2048characters). Under one lock it first
changes a recognized pending state into a terminal tombstone, erasing stored
nonce/verifier; only then does it compare the browser digest and exact
issuer/client/redirect. A recognized-state attempt burns the transaction even
if those bindings/code fail. Wrong/unknown/expired/consumed state cannot return
exchange material. Tombstones occupy the same fixed capacity until their original
deadline; there is no retry, eviction to admit a new state or resurrection path.
Callbacks must carry the actual response issuer, not an expected value filled in
to bypass validation. Exact configured bindings and PKCE follow the redirect-flow
security guidance, without claiming an implemented OAuth client. [RFC9700 §2.1.1](https://www.rfc-editor.org/rfc/rfc9700.html#section-2.1.1).

Successful consumption returns detached frozen `CodeExchangeMaterial` containing
only the exact issuer/client/redirect, presented code, verifier and expected
nonce. It has no principal, grant, authenticated flag, local token or session.
Its constructor is not proof: later trusted adapters must own the successful
consume call and keep the result private rather than accept caller-supplied DTOs.
Python cannot zero immutable strings or prevent malicious in-process inspection;
terminal records drop references, and downstream adapters must discard detached
material immediately after exchange/failure. No permanent secret storage exists.

Monotonic clock input must be finite/nonnegative and not move backward. Invalid
clock output/exceptions or stale concurrent samples clear pending secrets and
fail closed. Clock/entropy operations occur outside the lock; all authoritative
reservation checks happen inside it. Concurrent consumers have exactly one
winner; reentrant clock consumption cannot restore a terminal state.
`invalidate_all()` cancels currently stored local transactions; it does not stop
future begins or revoke provider/local sessions. Restart loses all transactions.
This single-process design is unsuitable for multiple API processes without an
independently reviewed atomic shared reservation/consume port. No such port is
implicitly configured or implemented here.

## Actual focused synthetic evidence

Existing core Python3.11.15, no installation, one invocation from rebuild root:

```text
python -B -m unittest tests.contracts.identity.test_oidc_code_transaction -v
```

Result: **14 passed in0.025seconds**, exit0 (capture143954). All entropy was
patched to deterministic synthetic bytes; clocks were fake. There were no real
authorization requests, browser sessions, issuer codes, tokens, keys or accounts.
The two contenders use local unit-test threads, joined before test completion.

Coverage: disabled default performs no clock/randomness operation; S256 and exact
one-use detached material; distinct request fields; exact wrong issuer/client/
redirect/code refusal and permanent consumption; separate browser binding rejects
wrong bytes/raw claims/Boolean; exact expiry and restart loss; fixed count includes
tombstones; concurrent one-winner and deterministic reentrant clock consumption;
invalid/backward/throwing clocks drop secrets; entropy shape/failure/collision
cannot overwrite pending state; policy/redirect bounds; redaction, cancellation
and network/config guards; raw callback/malformed state refusal. A later purely
typographical parenthesization of integer-literal test expressions changes no
test operation. No extra suite or runtime proof was run.

## Exact next ports and remaining gates

Main retains independent review, integration, CI and any later mounting release.
Before genuine login, concrete owners must provide and prove:

- An app start/callback route adapter that owns this process-local store and a
  separate unpredictable pre-auth browser binding, cookie/security/CSRF policy,
  duplicate/ambiguous parameter rejection, code-versus-error response handling,
  required actual response issuer and exact configured callback selection. That
  binding must originate from trusted app browser-session handling, never a raw
  body/header/claim, arbitrary bytes supplied by a caller or a verified Boolean.
  This slice implements no browser cookie, callback parser, route or HTTP request.
- A trusted authorization request builder with an independently qualified issuer
  endpoint and exact client registration. Do not infer endpoints or discover keys
  from the callback/issuer string. Provider PKCE/issuer-response interoperability
  remains unobserved.
- A private bounded token-exchange adapter that owns successful consumption and
  immediately uses the returned exact code/client/redirect/verifier once, with
  explicit transport/client-auth policy and timeout; discard material on every
  outcome. No retry based on reconstructed material. It must validate the token
  response, call the accepted cryptographic verifier with the original expected
  nonce and trusted issuer key custody, and never accept a constructible facts
  object as proof. No exchange or successful verifier call occurs in this slice.
- An atomic pending/consumed transaction and nonce custody port if deployment
  later requires persistence or multiple workers. The current process-local nonce
  is consumed once with its transaction; no persisted cross-process nonce/replay
  claim is made. A process restart deliberately abandons the flow.
- Current persisted exact issuer/opaque-subject mapping to the already existing
  owner and fresh binding/grant checks before any separately implemented local
  session issuance. No JIT enrollment, email/group/header authority or local
  bearer behavior is introduced. Actual logout/revocation/recovery, fallback and
  direct-backend isolation still require Main's independent bounded proof.

No HTTP/browser/config read, database, account, actual issuer/login/key/session,
installation, environment/dependency change, WSL, Git or mounted backend occurred.
Only official public OIDC/OAuth documentation was read over the internet. All
owned unit operations are settled. Default-disabled source readiness is not
provider compatibility, production readiness or permission to enable SSO.
