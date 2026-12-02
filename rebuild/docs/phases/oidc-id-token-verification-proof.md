# E5 bounded ID-token verification source preparation

Status: **SIGNED PROOF INCOMPLETE / HARNESS CORRECTION PREPARED**. The initial
worker delivery ran only inert checks. Main subsequently reports an actual
Windows signed-suite result of **7 passed / 1 error**, not accepted all-eight
proof. This worker prepared the bounded harness correction below without a
signed rerun. App/default policy stays disabled; upstream issuer/OIDC login and
independent acceptance remain pending.

## Observed dependency prerequisite

Read-only checks found no joserfc or cryptography in the shipped uv.lock/manifest.
The existing core CPython3.11.15 environment has neither package. A second existing
Python3.11.15 interpreter has cryptography46.0.7, but no joserfc. Only installed
metadata was inspected; no crypto module was imported or package installed.

Current exact acceptance prerequisite: **joserfc==1.8.0 and
cryptography==51.0.0**, with their complete platform-specific transitive lock and
artifact hashes owned/reviewed by the backend dependency owner. Main released
this source-only delta after its metadata qualification of51.0.0. These pins are
not installed, a platform compatibility proof or accepted runtime dependencies.
No shared lock change or environmental fallback is included here.

Chronology: the initial source preparation provisionally pinned46.0.7 solely
because that version was observed in a different local interpreter. That old pin
was explicitly not security-qualified and is now superseded, not an acceptable
fallback. Its initial source SHA256 was
`BABB148859752734E7D506E52744A9C3650738D20C6A8C51DC1C46D4B3181D7B`;
initial test SHA256 was
`26AF770C9D21C70C1A1ACA19953E5A7A4F1E52CC4AD8704663F30C4BC68BA871`;
initial proof SHA256 was
`86CE3C28F3374F56A7FEE97625EE6A4BD85B501FBAB66696B92C34F0ED93A405`.
The original fourteen-test result below applies to that initial source snapshot.

Official joserfc release metadata documents1.8.0 on3November2026, Python>=3.11 and
cryptography>=45.0.1. The exact tagged API was inspected for keyword compatibility.
[Changelog](https://jose.authlib.org/en/changelog/),
[1.8.0 package metadata](https://github.com/authlib/joserfc/blob/1.8.0/pyproject.toml),
[cryptography46.0.7 release metadata](https://pypi.org/project/cryptography/46.0.7/).

## Actual-library branch and trust boundary

`services.api.identity.oidc_id_token.verify_id_token(token, policy=..., keys=...,
now=...)` is prepared for a trusted backend issuer adapter. It accepts only an
exact typed policy and explicitly supplied issuer-bound public-JWKS bytes. There
is no verifier callback, caller verification Boolean, proof flag, remote key URL,
HTTP/config/env lookup, token exchange or automatic key refresh. The caller must
own trusted issuer configuration and a fresh UTC time value; supplying arbitrary
keys is not proof that an external issuer owns them.

Only `_decode_verified` imports actual joserfc after checking exact package
versions. It imports the selected RSA public JWK with `jwk.import_key(...,
key_type='RSA')` and calls `jwt.decode(..., algorithms=['RS256'],
decoder_cls=_StrictJSON)`. Signature verification is exclusively delegated to
joserfc/cryptography; there is no manual RSA/signature implementation or signing
path. Missing/wrong dependencies fail `crypto_unavailable`. Library rejection
fails with fixed `signature_invalid`. Its error text mentions the acceptance
prerequisite; runtime version checks alone do not prove project review occurred.

API evidence: [official JWT API](https://jose.authlib.org/en/api/jwt/),
[JWT guide/custom decoder](https://jose.authlib.org/en/guide/jwt/),
[exact1.8.0 JWT source/API](https://github.com/authlib/joserfc/blob/1.8.0/src/joserfc/jwt.py),
[exact1.8.0 JWK import API](https://github.com/authlib/joserfc/blob/1.8.0/src/joserfc/jwk.py).
The library decode operation does not replace application claim-policy checks.

## Fixed bounded profile

- One predeclared asymmetric algorithm, RS256. No negotiation, none/HMAC/other
  asymmetric fallback, JWE, detached payload or unencoded payload support.
- ASCII compact token<=16384bytes, exactly3 canonical unpadded base64url segments;
  header<=1024decoded bytes, claims<=8192, signature256–512bytes. JSON rejects
  duplicate names at every depth, non-object roots, nonfinite/floating numbers,
  deep/large structures, oversized strings and lone surrogates. Parsing untrusted
  header/claims is screening only, never evidence of authenticity.
- Header allows only alg/kid/optional typ=JWT. Key ID is required and bounded;
  embedded JWK, jku/x5u, crit, b64 and all unrecognized headers are refused.
- Explicit JWKS<=65536bytes,1–8public RSA keys, unique bounded IDs, alg=RS256,
  optional use=sig and key_ops=['verify']. Only public n/e and approved metadata
  fields are admitted; private/symmetric/certificate/URL fields reject. Modulus
  encoding is canonical, odd,2048–4096bits; exponent is65537; selected signature
  byte length must match. These are public-number format/policy checks, not manual
  cryptographic verification. Unknown/duplicate kid never selects a fallback key.

Claims are screened before and validated again after the actual library call;
returned header/claims must match the strictly parsed token. The limited profile
requires exact issuer, fixed single client audience (string or singleton list),
matching azp when present, exact request nonce, bounded opaque subject and strict
integer iat/exp. It limits issuance age/lifetime, rejects expiry at the boundary,
checks optional nbf/auth_time, and requires recent auth_time when max_auth_age is
configured. Extra audiences are refused. This intentionally narrower profile
follows the relevant issuer/audience/nonce/signature/time requirements; it is not
a general OpenID implementation.
[OpenID Core3.1.3.7](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation).

Default issued-age cap is300seconds, lifetime cap3600, clock skew0 (at most30).
Expected nonce must be32–128 visible ASCII characters, supplied by the trusted
request owner. No entropy or one-use consumption is proved by comparing strings.
Expiry does not gain skew. Optional max_auth_age is bounded1–300seconds. The
existing identity contract supplies the restricted HTTPS issuer/opaque subject
rules. Unexpected extra claim fields are bounded and never returned or treated as
email/group/role authority; access-token hashes/claims are not validated here.

`VerifiedIDTokenFacts` may be returned only after the actual pinned-library
decode succeeds and the verified claims pass: issuer, subject, client audience,
issued/expiry timestamps and optional auth_time. It contains no local principal,
case grant, cookie or session. Its redacted DTO constructor itself proves nothing;
a later trusted adapter must own the successful verifier call rather than trust
an arbitrary facts object supplied by a caller.

## Actual inert evidence

Existing core Python environment, once, no installation:

```text
python -B -m unittest discover -s tests/contracts/identity -p test_oidc_id_token.py -v
```

Result:14 tests passed in0.029seconds, exit zero. Fixtures are explicitly inert:
zero-filled dummy signatures, synthetic non-issued public-number shape and
synthetic claim JSON. They are neither real keys nor signed tokens. Package
metadata guards force dependency absence/drift; no test substitutes a successful
crypto verifier or produces a VerifiedIDTokenFacts from a mock decode.

Coverage: default disabled; missing/wrong dependency and absent module failclosed;
Boolean/raw-claim inputs; algorithm/keyid/remote-header rejection; duplicate JSON
including nested members; shape/base64/JWE bounds; issuer/client/audience/azp/
nonce/subject refusal; issued/expiry/nbf/auth_time bounds; public-keyset mismatch,
private/remote/symmetric material and malformed/duplicate keys; private claim
screening explicitly not verified facts; policy bounds/redacted ordinary errors;
and inert operation under network/config guards. No failure/retry or other suite
was run. No source dependency, shared lock, app or runtime was modified.

## Acceptance gates and handoff

### Exact-gate delta: actual inert evidence

The existing core Python ran only these three affected methods of
`tests.contracts.identity.test_oidc_id_token.InertIDTokenTests`:

- `test_default_disabled_before_token_keys_or_dependencies`
- `test_supported_shape_still_unavailable_never_verified_by_inert_fixture`
- `test_dependency_version_drift_and_absent_module_fail_closed`

Result: **3 passed in0.007seconds**, exit zero. The drift method now explicitly
rejects the superseded46.0.7 with joserfc metadata otherwise matching. No optional
package, genuine signed test, RSA generation or actual decode was executed. No
other suite was rerun. Default discovery exposes fourteen inert tests and eight
genuine tests; the latter explicitly skip if the exact optional pair is absent.
Those eight future skips are intentional for dependency-free contract CI and are
not a signed-proof result.

### Initial genuine signed-suite preparation (historical)

`GenuineSignedIDTokenTests` has exactly eight tests. Only its later execution
imports joserfc and generates two ephemeral synthetic2048-bit RSA keys in memory,
using official `jwk.generate_key`, public `as_dict(private=False)` and
`jwt.encode(..., algorithms=['RS256'])` APIs. No key/token file or log is written.
[Official JWK API](https://jose.authlib.org/en/api/jwk/),
[official JWT API](https://jose.authlib.org/en/api/jwt/).

Prepared coverage: genuine RS256 success returning only limited redacted facts;
payload and signature tampering after signing; wrong RSA public key with the same
kid; validly signed forbidden headers/unknown kid plus algorithm-header mutation;
validly signed wrong nonce/audience/issuer; expired/future/stale issued claims;
and successful verification under network/config guards without local authority.
Cryptographic operations use the real library, with no successful decode mock.
The suite is source preparation and may reveal library/platform mismatches when
first executed; it has **no actual signed result** in this delivery.

Main-specific preconditions: Backend first accepts the optional complete hashed
lock for exactly joserfc1.8.0/cryptography51.0.0 and an approved compatible Python
environment. Main must separately authorize that owner's installation and actual
ephemeral signing window. From the rebuild root, with that interpreter and root
on its import path, the later opt-in command is:

```text
python -B -m tests.contracts.identity.test_oidc_id_token --require-signed
```

This dedicated runner returns nonzero before key generation if dependency metadata
is absent/drifted or the discovered signed-suite count differs from8. After running,
it accepts only **8 tests run, 0 skipped, 0 failures/errors**. Plain unittest
discovery succeeding with skipped signed tests cannot satisfy this gate. The
dedicated command was not run here. Lock/artifact/platform review, independent
source review and actual signed output remain for Main; version strings alone
cannot establish acceptance or issuer custody.

Backend dependency owner must qualify/lock/install a reviewed exact dependency
set in its assigned window, then independently exercise generated synthetic
signatures with the real library: valid selected key, tampered signature/header/
payload, wrong key/algorithm, malformed key material, duplicate JSON, all request
claim constraints and no untrusted endpoint/key fallback. None is executed here.

### Main's Windows result and bounded harness correction

Main reports a later actual Windows run with its exact four verified wheels and
OpenSSL4.1.1: **7 tests passed / 1 ERROR**. This is an incomplete, unaccepted signed
proof, not eight passing tests. The error was in
`test_offline_success_has_no_network_config_or_local_authority`: its global
`Path.read_text` denial also blocked the real `importlib.metadata.version` reads
inside production `_decode_verified`, producing `crypto_unavailable` at line254.
The initial fixture overreached; production dependency checking was behaving
fail-closed and has not been changed or weakened.

Only this signed test's harness now discovers each actual installed joserfc and
cryptography distribution's single dist-info/METADATA entry through the real
distribution API before entering the guard. During verification it permits
`Path.read_text` only at those two resolved metadata paths and delegates to the
original real reader. Every other such read still raises a fixed assertion; a
synthetic external-config probe asserts that denial without reading a file.
Socket connection denial, actual signature decoding, live exact version checks,
limited-facts/no-grant/no-authenticated assertions and disabled-policy refusal
remain. No version value or successful decode is stubbed. Metadata enumeration is
test dependency setup, not external application configuration or issuer discovery.

This correction changed only the test and this proof, with no install, signed
rerun, key generation or verifier edit by this worker. One source-only AST check
is the bounded local verification; it does not execute the test or establish
cryptographic success. Main owns one changed Windows proof using its accepted
exact optional environment and the existing `--require-signed` runner; all8 must
run successfully with zero skips/errors before that signed proof can be accepted.

Pocket ID release/algorithm/key metadata interoperability remains **unobserved**;
RS256 preparation is not a provider compatibility result. A trusted issuer adapter
must own authenticated discovery/JWKS custody and rotation, exact client/nonce
request binding, state/PKCE/code exchange, one-use nonce replay protection and
current persisted owner mapping. Complete token-response/access-token validation,
sessions, logout/revocation, recovery and direct-backend isolation remain separate.
Do not mount this module or enable SSO on the strength of inert tests or package
version presence. Default policy and app remain disabled/unwired.

Only oidc_id_token.py, test_oidc_id_token.py and this proof are new. No real keys,
tokens, external auth/account/config, DB/network runtime, store, installation,
WSL, Git, shared-source change or active owned operation occurred. Official public
metadata/documentation reads were the only internet activity. Main owns review,
dependency allocation, CI and any later actual proof.
