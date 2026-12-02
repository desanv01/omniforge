# E5 synthetic HTTPS exchange fixture preparation

## Preserved post-merge negative-TLS checkpoint

Before this fixture-only correction, source SHA256 was
`9CF0E958FE6168E300E6A973F3A3978141BD5FB2917900D4892B50A3D277B04F`
and proof SHA256 was
`74280121E13F7052359B343566F237339B5D5149D06119F41ED947099B0BDA86`.
Main reports intended head f1831e7 passed all workflows including exact4/4 on
Windows/Ubuntu and merged at4115012566e25893920b81ad2921ddad3c0f7ab6.
Post-merge Windows job143857575979 failed closed with tests4/skips0/errors0/
failures1/cleanup_complete=true and only test_wrong_ca_refused_before_http named;
Ubuntu passed. The specific assertion/root cause remains **unobserved**. This
checkpoint does not infer that a server alert/reset classification caused it.
The following candidate corrects the evidence boundary and adds assertion-stage
diagnostics; Main still owns real changed local/hosted execution.

Previous diagnostic candidate (historical): **SOURCE AND FAKE CHECKS ONLY**.
The hosted Windows cause remains unobserved. This release does not change any
production source, optional pin, certificate/TLS behavior, protocol case, timeout,
skip rule or successful-result requirement. Only diagnostic classification,
child-summary validation/publication and fixed cleanup-stage error reporting
change. Parent summary validation additionally refuses duplicate/Boolean/malformed
fields and unknown failed-test names; this strengthens rather than relaxes checks.

## Preserved original freeze and diagnostic release

Before this diagnostic mutation, source SHA256 was
`CD2F50FBC9472F5F7D05C50D1B7C4A9F1D49BFB554D55B50747CE1C462F3063E`
and this proof SHA256 was
`351098B6983DF454207DA7D96C87D9D4FDD0F7FE27799110A4725DE3E3C76045`.
The exact original bytes/history are retained by Main's PR169 initial head
`386a15bbc59680364b24a3246f2539a5d2075d7a`; those baseline files must not be
overwritten in that frozen review evidence. This entry records the baseline
before changing the sibling fixture. Historical preparation statements below
describe that initial delivery, not the later Main execution windows.

Main reports local exact Windows4/4 and hosted Ubuntu4/4 PASS at that head.
Hosted GitHub Windows job143849135545 exited1 after approximately2.1seconds,
printing only the original generic prerequisite/execution/cleanup error. The
same hosted optional pins and existing signed fixtures passed. **No cause was
observed**. These results are preserved as reported; generic failure timing is
not evidence for a source/pin/TLS/platform diagnosis. This finite release adds
closed diagnostic distinctions only; no unchanged CI retry or guessed production
correction is authorized here.

Initial worker status (historical): **SOURCE PREPARATION / AST ONLY / REAL EXECUTION NOT RELEASED**.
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

## Closed diagnostic taxonomy for the candidate

Diagnostics are one-key JSON records with `fixture_diagnostic` and a fixed code.
When the parent receives a valid single child diagnostic record, it publishes
only its allowlisted code under `fixture_child_diagnostic`; arbitrary child stderr
is reduced to `child_stderr_present`, never echoed. Numeric exit values, paths,
exception messages, actual/expected hashes or version values, raw stdout/stderr,
headers, wire/token/key/secret bytes and tracebacks are never diagnostic fields.

| Fixed code or finite expansion | Distinction |
|---|---|
| preflight_python | Unsupported interpreter family/minor profile |
| preflight_dependency_NAME_absent | Exact named optional distribution absent |
| preflight_dependency_NAME_unavailable | Metadata access failed |
| preflight_dependency_NAME_mismatch | Observed metadata differs from exact pin |
| preflight_source_NAME_unavailable | Reading exact immutable source failed |
| preflight_source_NAME_mismatch | Exact source digest differs |
| parent_temp_create | Parent-owned temporary-root construction failed |
| child_start | Child process creation failed |
| child_timeout | Child did not communicate within the unchanged90second window |
| child_communication | Child communication failed for another reason |
| child_termination | Owned unfinished child could not be killed/drained within the existing bound |
| child_temp_root | Child rejected/could not validate its empty owned-root shape |
| child_suite_count | Declared/discovered count differs from4 |
| child_suite_execution | Runner itself raised outside normal unittest results |
| child_cleanup_check | Child could not inspect post-suite cleanup state |
| child_stderr_present | Any child stderr invalidates acceptance, even if its own code is safe |
| child_exit_nonzero | Child exit is nonzero/unavailable; no raw exit value is reflected |
| child_summary_missing | No bytes summary was received |
| child_summary_invalid | Oversize/invalid/duplicate JSON, wrong fields/types or unknown test name |
| child_test_result_rejected | Valid summary has wrong count, skips, errors/failures or failed names |
| child_cleanup_incomplete | Valid summary reports incomplete child cleanup |
| child_result_rejected | Aggregate parent refusal after the preceding distinctions |
| parent_cleanup | Owned temporary-root removal/existence check failed |
| explicit_runner_required | Missing/unsupported explicit runner flag |
| unexpected_exception | Unclassified error or attempted unknown diagnostic code; no detail reflected |

Dependency NAME expands **only** to joserfc, cryptography, cffi or pycparser.
Source NAME expands **only** to code_transaction, code_exchange, token_transport
or id_token. These are closed code labels, not filenames/paths supplied by an
exception. All candidate exact version and production SHA256 pins remain the
same as the immutable table and original runner above.

A valid child summary is republished under `fixture_child_summary` only after
complete closed-schema validation. It contains schema_version=1, bounded integer
counts, Boolean cleanup_complete, and a list containing only the four exact
declared method names above. It may show safe failed-case names even when the
child exits nonzero. Unknown/oversize/duplicate JSON, Boolean counts, unknown
test-name strings or unexpected keys cannot be reflected. Zero skips,4run,
zero errors/failures, empty failed list, clean child, empty stderr and exit0
are all still required; a valid summary alone never promotes failure to pass.

## Actual diagnostic-only verification

No fixture or optional crypto module was imported, preflighted against the real
environment or executed. Selected diagnostic functions/constants were extracted
from the source AST into a separate fake namespace; metadata/files/digests,
temporary roots, child process/timeout and cleanup were fakes. No actual subprocess,
temp directory, socket, listener, key/certificate or test scenario was started.

The first fake-check attempt (373c13, exit1) stopped because the check's synthetic
sys object lacked stderr. After the check harness gained captured stderr, thirteen
child-summary/preflight fake checks completed before the combined attempt
(a208cd, exit1) stopped in its first parent branch: its synthetic Path had been
assigned as an instance rather than a constructor. Neither error was a production
fixture observation, and neither changed production/source acceptance behavior.

One narrowed follow-up corrected that fake Path constructor and exercised only
the four parent paths. Capture9aa7f5, exit0:

```text
PASS: AST and4 targeted fake-parent checks (success, startup failure,
timeout/kill, cleanup failure); no fixture import, process/tempfile/network/
crypto execution.
```

The preceding thirteen checks covered valid success summary; valid named failure
with nonzero child exit; unknown failed-name redaction; arbitrary stdout/stderr
redaction; recognized child prerequisite code plus absent summary; Boolean and
duplicate-summary rejection; skip refusal; child-cleanup refusal; matching fake
preflight; absent joserfc; drifted cryptography; and source-digest mismatch. A
sentinel private marker was asserted absent from captured output. The parent-only
follow-up also asserted cleanup in all four paths. Source AST still contains
exactly4 protocol test methods. These checks establish diagnostics/refusal control
flow, not actual hosted Windows cause or a passing new real-protocol fixture.

The candidate is for independent review. Main owns any changed exact-head CI or
controlled runtime release and the weekly guard. Do not retry the unchanged
failure, speculate that newline/path/TLS/optional metadata caused it, change source
pins to make it pass, publish raw child output, or infer provider/login acceptance.
The next changed runner must supply observed closed diagnostic evidence before a
cause-specific correction can be justified.

## Current candidate: real client certificate-refusal observation

Status: **FIXTURE-ONLY NEGATIVE-TLS EVIDENCE CORRECTION / SOURCE AND FAKE CHECKS**.
The original failing assertion/root cause remains unknown. This change makes
client certificate-chain/hostname refusal independently measurable rather than
requiring the peer to classify a TLS alert identically on every platform. All
four exact production SHA256 pins, optional pins, workflows, real signature checks,
four cases, zero-skip requirement, deadlines, no-HTTP, replay and cleanup checks
remain unchanged. No production source or workflow is edited.

The fixture scopes a pass-through `SSLSocket` subclass to the exact private
SSLContext already constructed by production DirectTokenTransport. It uses the
documented instance `sslsocket_class` hook, requiring the original actual
SSLContext/CERT_REQUIRED/hostname policy and default socket class. It overrides
only do_handshake to call the real superclass implementation with the original
arguments. Only an actual `SSLCertVerificationError` is observed and immediately
re-raised unchanged to production refusal/cleanup. No certificate verification,
network I/O, context, socket factory, exception or success is mocked in the later
real fixture. The context hook is restored on exit, including exception paths.
[Python3.11 socket-class hook](https://docs.python.org/3.11/library/ssl.html#ssl.SSLContext.sslsocket_class),
[verification exception/code](https://docs.python.org/3.11/library/ssl.html#ssl.SSLCertVerificationError).

An observation records only local/remote socket tuples and the integer verify
code, never the exception/message, certificate/private bytes or request data.
It requires that the socket belongs to that exact client context, has the exact
configured server hostname, dials the selected loopback port, and uses a loopback
local address. After the server finishes, that local tuple must exactly equal
the peer tuple observed on its one accepted connection. Exactly one matching
certificate error is required. No unmatched, duplicate or absent observation
passes. Socket tuples are private in-process comparison inputs, never diagnostic
output.

Wrong-CA admission requires one actual certificate-chain verification code from
the narrow OpenSSL set2/19/20/21 (issuer unavailable, untrusted self-signed chain,
local issuer unavailable or inability to verify the first certificate). It cannot
be satisfied by the hostname code, generic SSL failure, reset, timeout or a
transport_failed error alone. Wrong-hostname independently requires code62, with
the correct CA and the intentionally unmatched DNS SAN. Unexpected verification
codes are an explicit refusal/gap, not a fallback. The production class still
validates the chain and hostname with its actual CA trust and unchanged TLS policy.
[OpenSSL verification errors](https://docs.openssl.org/3.5/man3/X509_STORE_CTX_get_error/).

The server separately records its handshake-phase outcome. Only a recognized
certificate-related TLS alert, SSL EOF/zero-return or ConnectionResetError during
that handshake may accompany the corroborated actual client certificate refusal.
The recognized alert reasons are a closed certificate-alert set in source.
Timeout, arbitrary OSError/SSL error, post-handshake failure, a completed HTTP
request, missing/wrong client error, mismatched connection or failed cleanup cannot
be accepted. Positive and signed-wrong-nonce cases still require a completed server
handshake and one HTTP request; neither uses the observer. Every negative case
still requires transport_failed, exactly one connection, zero HTTP requests, no
server protocol/cleanup failure, settled thread/socket, restored client context,
then transaction_rejected replay with no second credential acquisition/connection.

This changes the fixture's proof boundary, not the production transport or claim
that a reset caused the observed Windows failure. Main must execute the changed
candidate to establish actual observation/API compatibility on each platform.
The supported hook needs no shared source change; inability to use it fails the
exchange_outcome stage rather than weakening verification or accepting a generic
reset. No real observer/TLS run occurred in the worker.

## Closed assertion-stage diagnostics

The approved fixed diagnostic taxonomy remains. The closed child summary now
additionally requires `assertion_stages`, a mapping whose keys exactly equal the
allowlisted failed_tests set and whose values are only these fixed labels:

```text
preparation exchange_outcome limited_facts client_context_restored
server_completion server_failure connection_count http_count
client_certificate_refusal peer_handshake_outcome replay_rejected
credential_count replay_connection_count cleanup complete unexpected_stage
```

The original count/result/cleanup fields keep their meaning and acceptance rules.
Passing summaries require an empty stage map as well as an empty failed list.
Unknown stage/test strings or wrong/missing map keys fail child_summary_invalid
before publication. Stages report where a guard failed, not raw assertion details,
verification code, socket tuple, error message, path or traceback. Existing JSON
summary validation/refusal and no-stderr/nonzero-exit behavior remain enforced.

## Actual current source/fake evidence

One AST-selected helper invocation b68c6d, exit0: **21 helper-only fake checks**.
It parsed the entire candidate, retained exactly4 protocol test methods and ran
only extracted observer/server-helper/summary code against fake SSL classes,
context/socket objects, events and time. No actual SSLContext or socket was
created; no fixture module, optional crypto, protocol test, listener, process,
temporary runtime directory, certificate/key or real handshake was executed.

The ten observer cases check superclass call/return and unchanged error rethrow;
chain and hostname code separation; rejection of wrong verification code, generic
reset, no certificate error, wrong remote/context/hostname/server peer and duplicate
observation; and restoration of the original socket class on every path. Six
server-helper cases check EOF, zero-return, reset and known alert classification,
generic SSL/timeout refusal, zero HTTP and one owning close/completion signal.
Five closed-summary cases check a valid named client-certificate stage and rejection
of private unknown stage/test names, missing stage keys and Boolean count. These
are fake control-flow checks, not real certificate-refusal or hosted acceptance.

Main owns independent review and one changed exact local/hosted verification, with
the same strict explicit runner and immutable production/dependency pins. No
unchanged CI retry, configured issuer/provider/account/credential, installation,
Git, new workflow or production mounting occurred here. All source/fake operations
settled synchronously and no runtime handles remain owned.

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

## Observed Windows rerun with the certificate witness

The coordinator ran the corrected fixture once on Windows AMD64 with CPython
3.11.15, stdlib OpenSSL 3.5.6 and the same admitted optional packages. The runner
reported four tests, zero skips, errors or failures, an empty assertion-stage map
and completed fixture cleanup. The command exited 0 in about 5.15 seconds,
including the preflight. Both certificate-negative cases completed with their real
client verification witness and zero HTTP requests. The first hosted Windows
assertion and its root cause remain unknown. Hosted acceptance is separate.
