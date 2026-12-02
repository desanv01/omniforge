# E5 authorization-code exchange boundary preparation

Status: **DEFAULT DISABLED / SYNTHETIC REFUSAL EVIDENCE ONLY**. Eleven focused
checks passed after the bounded fixture correction recorded below. No successful
cryptographic verification, genuine token exchange, login, owner/principal
mapping, grant or session issuance occurred in this slice.

## Source boundary

Only three new files are delivered: `oidc_code_exchange.py`, its focused tests and
this proof. Frozen PR163 transaction source and accepted PR162 verifier remain
untouched. The existing personal SSO plan selects a direct backend Pocket ID RP,
openid-only requests/no refresh flow, and separately reviewed client-secret
custody. It does not yet specify an admitted concrete custody adapter.

This source chooses exactly **client_secret_basic**, an OIDC-defined confidential
client authentication mode, with OAuth form-encoding of client ID and secret
before constructing HTTP Basic credentials. It offers no auth-mode negotiation,
client_secret_post, unauthenticated fallback or JWT assertion implementation.
[OpenID Core client authentication](https://openid.net/specs/openid-connect-core-1_0.html#ClientAuthentication),
[RFC6749 §2.3.1](https://www.rfc-editor.org/rfc/rfc6749.html#section-2.3.1).
This is a prepared profile choice, not observed Pocket ID client compatibility.

`CodeExchangePolicy` pins exact issuer/client/redirect/token endpoint, context
revision and auth mode, with enabled=False. The issuer/redirect rules reuse the
transaction and identity validators. Token endpoint is explicit HTTPS, same exact
authority as the issuer, with a path and no query, fragment, credentials or URL
normalization. Different-authority token endpoints are unsupported in this narrow
profile. No discovery, environment/config lookup or runtime setting is added.

`CodeExchange.exchange(callback, browser_binding=...)` owns consumption through
an exact `CodeTransactions` instance. It does **not** accept caller-constructed
`CodeExchangeMaterial`, token facts or a verified Boolean. Transaction code,
nonce, verifier and exact client/issuer/redirect checks must pass before credential
or transport access. Consumption is terminal even if every later step fails;
there is one send attempt and no retry/reconstructed-material fallback.

## Explicit trusted ports, not observed trust

Three required ports have no concrete live implementation in this source:

- `IssuerContextSource.load_current()` returns an exact frozen
  `CurrentIssuerContext` with configured bindings, revision and issuer-bound public
  JWKS bytes. The caller must admit this adapter and its trusted key/config custody;
  an arbitrary snapshot, header or request field establishes no provenance.
- `ClientCredentialSource.acquire(issuer=..., client_id=..., token_endpoint=...)`
  returns an owned temporary exact `SecretValue`. This reuses the admitted redacted
  byte-buffer wrapper, **not** the provider enrollment/store namespace or automatic
  credential discovery. A real separately admitted OIDC-client credential binding
  and private source are missing. Raw bytes, Boolean or malformed/control-containing
  secret returns fail closed. The temporary wrapper clears in a finally block;
  immutable Python string/header/body copies cannot be securely zeroed and must
  stay inside the bounded private exchange lifetime. No actual store was read.
- `TokenTransport.send(TokenRequest)` is a trusted, unimplemented transport seam.
  Its command is fixed POST, form content type, JSON accept, Basic auth, HTTPS
  verification/hostname checking, no redirects, no ambient credentials/proxies,
  five-second timeout and32768-byte response limit. The adapter must enforce limits
  during I/O/streaming and prohibit request/response/header/body logging, cookies,
  hooks, retries and redirects. A typed port or request flag is not proof of TLS
  enforcement. No networking implementation or transport-attestation Boolean is
  provided. Real transport admission remains an explicit gate.

The form contains only grant_type=authorization_code, code, exact redirect_uri
and the original S256 code_verifier, capped at8192encoded bytes. The client ID
appears in the Basic credentials; a client secret never appears in the form or
returned DTO. [RFC6749 token request](https://www.rfc-editor.org/rfc/rfc6749.html#section-4.1.3).

Current context is checked after consume, after credential acquisition, after
the send and after verification. Exact configured revision/key bytes must remain
unchanged, and fresh integer UTC time may neither regress nor advance more than
five seconds from the initial context check. Changed/revoked context must be
expressed by the trusted adapter as changed revision or refusal; no raw active
flag can confer trust. There is no persisted/current owner authority check here.

## Closed response and actual verifier

Only exact `TokenResponse` is accepted: status200 (non-Boolean), exact endpoint,
bytes1–32768, at most16 bounded unique headers, JSON content type (optionally
charset=utf-8), Cache-Control:no-store, Pragma:no-cache, no Location and no content
encoding except identity. Every redirect, HTTP error, missing cache/header control
or transport exception becomes a fixed redacted refusal; OAuth error descriptions
are never reflected or logged.

The UTF-8 JSON parser rejects duplicate members, nonfinite/floating numbers,
non-object roots and all unknown fields. It requires bounded access_token,
token_type exactly Bearer and id_token, permitting only optional bounded
refresh_token, expires_in integer1–3600 and scope exactly openid. Access/refresh
values are checked for this narrow response profile then discarded, never returned
or retained for refresh/introspection. Token-type/header/claim syntax is narrower
than general OAuth and intentionally may refuse otherwise valid providers.
[OIDC token response validation](https://openid.net/specs/openid-connect-core-1_0.html#TokenResponseValidation).

Only `oidc_id_token.verify_id_token` can produce returned facts: it receives the
original consumed expected nonce, fixed issuer/client policy, current explicit
public-key set and fresh time. No injectable verifier/success callback, manual
JOSE or version bypass exists. The accepted verifier independently performs its
actual pinned-library signature and claim checks. Any verifier exception becomes
verification_rejected. A final context check must pass before its detached frozen
limited facts are returned. No upstream access/refresh token, credential, response,
local principal/grant/session or route result is returned.

## Actual focused evidence and preserved correction

Existing core Python3.11.15, no installs:

```text
python -B -m unittest tests.contracts.identity.test_oidc_code_exchange -v
```

Initial invocation9b5d4d: **4 passed / 7 failed**,0.032seconds. A synthetic code
fixture contained a space, which the existing transaction's visible-ASCII code
contract correctly rejected before exchange. The fixture was corrected to a
valid printable code; its special form characters remain covered. The refusal
matrix's synthetic transaction count was explicitly raised to16 so consumed
tombstones do not exhaust its independent cases. No production validation was
relaxed. One bounded rerun a3c063: **11 passed**,0.028seconds, exit0. No other suite
or repeated unchanged retry was performed.

Tests use deterministic synthetic transaction randomness/fake clocks, owned fake
SecretValue wrappers, fake transport and inert non-token strings. One path calls
the actual accepted verifier and observes its refusal before any cryptographic
operation. The nonce/key handoff test injects only an explicit verifier exception;
it never supplies a successful decode/facts object. These are orchestration/refusal
checks, not new signed-proof acceptance.

Coverage: disabled touches no ports; exact Basic/form escaping and fixed transport
commands; temporary wrapper clearing; accepted-verifier refusal and original nonce/
current-key handoff; replay and raw-material/wrong-browser refusal; context/key/
revision mismatches; context/time change during fake send; missing/wrong/erroring
credential source; transport failure without retry; closed status/endpoint/header/
JSON/field bounds; access/refresh discard and fixed redaction. Socket and config
read denial surround the fake request and actual malformed-token refusal path.

## Precise remaining owners and mounted proof gates

Main owns independent source review, CI, integration and any actual proof release.
Keep the app and policy disabled until separate accepted implementations establish:

1. Browser start/callback adapter owns pre-auth binding/cookies/CSRF, exact route
   and client registration, strict duplicate/error/code parsing and actual issuer
   response validation. It must call this orchestrator directly, not expose an
   exchange-material/facts acceptance API. Multiworker/persisted transaction and
   nonce custody remain separate from this process-local store.
2. A dedicated admitted private credential source binds the exact confidential
   client/issuer/endpoint and supplies an owned ephemeral wrapper; existing model
   provider credentials must never be reused implicitly. Current source contains
   no such custody adapter or real credential operation.
3. A qualified issuer adapter pins the selected Pocket ID release, exact client
   auth support/endpoint, signing algorithm, public-key origin/rotation and context
   invalidation. Generic metadata or supplied keys do not prove issuer custody.
4. A separately reviewed concrete transport enforces the fixed TLS, timeout,
   redirects/proxy/logging and streaming limits. Main must prove one controlled
   end-to-end exchange with real transport plus accepted actual verifier and nonce,
   wrong issuer/client/redirect/nonce/key/signature, stale context, errors/outage,
   replay, no credential/token logs and no endpoint fallback. No mounted or
   genuine exchange result is claimed by these fake tests.
5. Existing owner exact issuer/opaque-subject mapping, current revocation/grant
   admission and separate local session issuance, logout/recovery/direct-backend
   isolation and local fallback stay with their owners. Returned limited signed
   facts alone authorize no local action; no JIT/email/group/header mapping exists.

No HTTP/browser, config, DB, real account/issuer/code/token/key/session, environment,
dependency/install, WSL, Git or app mounting activity occurred. Public official
OAuth/OIDC documentation reads were the only network activity. Source-only port
preparation remains distinct from trusted-adapter admission and genuine login.
