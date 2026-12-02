# E5 synthetic HTTPS exchange fixture preparation

Status: **SOURCE PREPARATION / AST ONLY / REAL EXECUTION NOT RELEASED**.
Prepared four real-protocol synthetic cases joining the existing production
transaction, exchange, direct HTTPS transport and actual signed-token verifier.
No fixture import, test, certificate/key generation, listener, network request,
child/thread, temporary runtime directory or cryptographic operation was executed
by this worker. This document is not a passing integration result or login proof.

The 2December human pause interrupted preparation after the source file was
written. Its preserved SHA256 was
`E8F96A0AAA9BB9EFDA789C0C7A9BE746E538C9D558C70864A25740A001FC80F5`;
the proof did not yet exist. On direct human resume3December2026, this worker
completed only these two assigned files and AST evidence. Main owns the renewed
2% weekly guard, independent acceptance, integration and any later actual release.

## Exact scope and immutable inputs

Only `tests/integration/core/oidc_https_exchange_fixture.py` and this new proof
are written. The fixture preflight requires exact source bytes for:

| Production module | SHA256 |
|---|---|
| oidc_code_transaction.py | EFB490BDCCE6CEBDFF61F910F9155F46C307A34B314BB284C0F44A5D156689A2 |
| oidc_code_exchange.py | 231AB70090DD376A1EAF31285657FF05B7A4A98BD12FC7E7DC6F284487ADAA32 |
| oidc_token_transport.py | C8EDDCD1AF12AF8EF697C148E6BAC0C4C82E26647AA4E98AE366DAD4729370B7 |
| oidc_id_token.py | E45940BE1FE3DA9E1CA0F41723CF39FF5FF4C21411B486DE7C7A1374D6F809A5 |

These modules were read only. Exchange and transport hashes were rechecked upon
resume and matched. A changed source hash must stop the later fixture, not be
silently repinned or accepted as equivalent.

The strict preflight requires CPython3.11 and the already shipped exact optional
environment: joserfc1.8.0, cryptography51.0.0, cffi2.1.1 and pycparser3.12. Missing
or drifted metadata fails before certificate generation or socket allocation;
there are no skips and no installation/fallback. Imports of optional crypto
packages occur only inside later authorized scenario/certificate functions.
This preparation does not independently qualify a platform or TLS build.

## Prepared four-case protocol

The exact declared/discovered count is **4**, with no skip-promoted success:

1. `test_signed_success_and_one_use`: obtain real `VerifiedIDTokenFacts` only
   through production `CodeTransactions -> CodeExchange -> DirectTokenTransport
   -> verify_id_token`. Verify issuer/opaque subject/audience and fixed redaction,
   no principal/session/grant/authenticated attributes, then reject the identical
   callback before another credential acquisition or network connection.
2. `test_wrong_ca_refused_before_http`: client trusts a separately generated
   unrelated test CA, keeping the correct hostname. Expect transport_failed,
   server TLS refusal and zero parsed HTTP requests; replay also fails locally.
3. `test_wrong_hostname_refused_before_http`: client trusts the issuing test CA
   but requests foreign.invalid while the server certificate SAN names only
   issuer.invalid. The literal dial address remains127.0.0.1. Expect the same TLS
   boundary refusal before any HTTP request and local replay rejection.
4. `test_signed_mismatched_nonce_refused`: valid fixture signer/CA/hostname and
   authorized form, but the genuinely signed token contains an independent nonce.
   Expect verification_rejected, one parsed HTTP request and local replay refusal.
   The accepted verifier may reject nonce policy before signature processing;
   this case does not claim a separate successful cryptographic admission. The
   success case must establish actual signed verification independently.

All cases generate independent ephemeral synthetic material during the later run:
2048-bit RSA CA/server keys, a distinct2048-bit joserfc issuer signer, random
transaction state/nonce/verifier through the unmodified production transaction,
random fake pre-auth browser binding, fake code/client secret/access-token values.
These are disposable test identities; no real account, configured issuer or
credential-store reference exists. No successful verifier or transport mock is
present in the fixture. Production exact version, nonce and key checks stay live.

The X.509 CA is self-signed and explicitly CA-constrained; the server certificate
has critical non-CA/key-usage constraints, serverAuth EKU, issuer.invalid DNS SAN,
subject/authority key identifiers and a short synthetic validity window. SHA256
certificate signing and RSA generation are delegated to the shipped library.
Only the synthetic server certificate/key need exclusive temporary files for
`SSLContext.load_cert_chain`; CA/signer private keys stay in process memory.
[Official X.509 API](https://cryptography.io/en/latest/x509/reference/),
[official certificate-generation tutorial](https://cryptography.io/en/latest/x509/tutorial/).
The versioned51.0.0 tutorial URL was unavailable during initial preparation; the
official reference/API was consulted instead. No package was downloaded or run.

Each server binds one private AF_INET listener to127.0.0.1:0. The chosen ephemeral
port becomes the exact synthetic issuer/endpoint pin. The hostname is a reserved
.invalid name; production transport dials the supplied numeric loopback literal,
so no DNS, proxy, configured issuer/discovery or external endpoint is involved.
The redirect URI is a synthetic never-mounted loopback identifier; no browser or
callback listener is started.

The one-connection server validates exact POST path, Basic credentials, client,
Host, content type/accept/connection headers, canonical four-field OAuth form,
original code/redirect and S256 verifier challenge. It signs the original nonce
from the production authorization request except in the explicit wrong-nonce
case. Response is exact HTTP/1.1 200 OK, Content-Length, JSON Content-Type,
Cache-Control:no-store, Pragma:no-cache and Connection:close. It returns only
synthetic access/id tokens; the production exchange discards the access value.
No local principal, database, owner pairing, session, cookie or route is created.

## Runtime custody designed, not executed

The public runner first preflights exact dependencies/source, then creates its
own `omniforge-e5-https-` system-temp directory and one supervised child using the
same interpreter/module with `-B`. Windows launch uses CREATE_NO_WINDOW. The child
requires an empty owned temp-root shape, runs exactly the named class and reports
only counts, failed test names and cleanup status. Test tracebacks/output remain
in an in-memory StringIO, not published; stderr/extra output invalidates success.
Neither server thread nor fixture logs request/header/body/secret/key/token data.

Each case owns a subordinate temp directory. Only server certificate and synthetic
private key files are created exclusively (requested0600; Windows protection
depends on inherited OS ACLs, not a claimed POSIX permission guarantee). There is
no trust-store installation or retained fixture credential. Case-directory cleanup
must complete after socket/thread contexts unwind. Python cannot securely zero
all immutable copies; child termination and temp-file deletion are lifecycle
cleanup, not a forensic erasure guarantee.

Each server has one non-daemon thread and accepts at most one connection from
loopback. The listener polls with0.2second timeout; accepted socket is thread-owned.
TLS handshake has a2second socket timeout. Request receive/send timeouts are at
most2seconds and share a12second server deadline, with16KiB header/8KiB request
body bounds. Main test waits at most3seconds for completion. Exiting signals stop,
closes the listener and joins the thread for3seconds even on listener-close error;
an unsettled thread/listener fails the case. The thread closes its accepted owning
socket and always signals completion, recording cleanup failure without logging
exception detail. Production transport retains its independent single five-second
cooperative budget and exact socket cleanup unchanged.

The parent gives the whole four-case child90seconds. On timeout/interruption it
kills an unfinished child and drains/waits up to10seconds before its owned temp
directory is removed. No grandchildren are spawned. Thus a stuck non-daemon
thread cannot be mistaken for a passing/settled child. OS scheduling, process
kill/wait/close and filesystem deletion are not preemptive real-time guarantees;
unexpected failures produce no accepted result. If termination/cleanup fails,
Main must retain ownership of the exact reported operation and safely settle it;
this source cannot promise OS-level success under arbitrary kernel failure.

Success requires all4run,0skips,0failures,0errors, successful child exit, no stderr,
empty failed-test list, no remaining fixture thread/case directory, and removal of
the parent's owned temp root. Fixture subprocess cleanup is not proof of every
possible descriptor leak; actual bounded runtime evidence remains a later gate.

## Actual AST evidence only

One retained core Python invocation used `ast.parse` on source text only, with no
fixture import. Captureffaaae, exit0:

```text
AST PASS: parsed source; exactly4 declared test methods match count;
optional crypto imports remain deferred; strict runner/preflight definitions
present. Fixture not imported or executed.
```

This checks syntax/declared structure, not dependency availability, certificate
compatibility, subprocess/TLS behavior or test success. No unittest invocation,
runner preflight, network/listener/socket, crypto import/generation/signing,
runtime temp directory, install, environment/dependency change, WSL, Git or
production mount occurred. All source-preparation tools completed; no runtime
handles are owned or active.

## Main-specific release and remaining proof

After independent review of the exact two-file freeze and immutable production
pins, Main must explicitly release one disposable synthetic loopback window in
the already admitted isolated e5-oidc CPython3.11 environment. From rebuild root,
the future command is:

```text
python -B -m tests.integration.core.oidc_https_exchange_fixture --run-synthetic-loopback
```

Do not invoke its internal child flag directly, substitute dependencies, loosen
source pins or treat absent optional packages/skipped cases as pass. The worker
has not executed this command. Main should capture sanitized aggregate result,
exact interpreter/OpenSSL/optional package versions, elapsed outcome and verified
child/thread/socket/temp settlement. Any first-run library/platform mismatch is
an actual gap to correct/review before retry, not a prepared passing result.

Even four genuine synthetic successes would establish only this isolated test
protocol. Pocket ID release/client-auth/endpoint/CA/address/JWKS custody, real
browser state/nonce callback handling, client-secret enrollment/storage, current
owner/binding/grant admission, session issuance/revocation/recovery and direct
backend isolation remain separate accepted adapters/proofs. App/default SSO stays
disabled and unwired. No configured issuer, real account, production authorization
or successful local login follows from this fixture.

## Observed Windows loopback result on 3 December 2026

After source review, the coordinator ran the exact fixture once on Windows AMD64
with CPython 3.11.15, stdlib OpenSSL 3.5.6 and the admitted optional package
versions specified above. All four cases passed with zero skips. The fixture
confirmed cleanup of its child, thread, sockets and temporary files. The
command, including the preflight, exited 0 in about 3.6 seconds.

The existing optional JOSE Windows and Ubuntu jobs also invoke the same strict
fixture runner after the signed ID-token cases. The hosted command must pass all
four loopback cases on its tested revision. It uses synthetic local keys and an
IPv4 loopback endpoint. Configured issuer interoperability and application-mounted
sign-in remain separate work.
