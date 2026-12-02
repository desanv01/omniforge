# E5 exact token HTTPS transport preparation

Status: **DEFAULT DISABLED / SOCKET SIMULATORS ONLY**. A concrete stdlib direct
HTTPS adapter is prepared for the frozen exchange boundary. No connection,
listener, actual certificate, credential, token, issuer or login was exercised.
Twelve initial simulator tests passed; one added cumulative-deadline test passed
separately. Main retains independent review and any actual transport admission.

## Exact dependency and resource pins

Only new `oidc_token_transport.py`, its focused test and this proof are owned.
The existing exchange SHA256 remains exactly
`231AB70090DD376A1EAF31285657FF05B7A4A98BD12FC7E7DC6F284487ADAA32`.
Transaction, verifier, app/settings, environment and dependency locks are untouched.

This adapter uses shipped Python stdlib socket/ssl/select, no third-party HTTP
package or new vendor dependency. Actual read-only interpreter metadata:
**CPython3.11.15 / OpenSSL3.5.6 (7April2026)** in the retained core environment.
Those identify the simulator host, not an accepted deployment TLS/security pin.
Main/backend must qualify the actual Python/OpenSSL build before mounting; no
platform or upstream interoperability is inferred. The independent verifier's
joserfc1.8.0/cryptography51.0.0 optional pair is not imported by this transport.

`TokenEndpointPin` requires exact issuer/client/redirect/token endpoint plus one
canonical owner-supplied numeric IPv4 address, and defaults enabled=False. Existing
exchange binding validators require HTTPS token endpoint on the issuer's exact
authority. No caller request may select an alternate endpoint/address, proxy,
trust store or client certificate. The issuer adapter must qualify and refresh
address/trust custody outside a request window by replacing the adapter; there
is no DNS lookup, resolver, alternate-address fallback or address rotation here.
IPv6/hostnames as dial addresses, unspecified/multicast/broadcast addresses and
dynamic endpoint negotiation are unsupported.

An enabled constructor privately creates `SSLContext(PROTOCOL_TLS_CLIENT)` with
CERT_REQUIRED, hostname checking, TLS>=1.2, HTTP/1.1 ALPN and explicitly supplied
bounded ASCII CA PEM using cadata only. It never loads default/system CA paths,
environment trust variables or a client certificate. SNI/certificate hostname is
the configured issuer endpoint hostname, independently of the numeric dial IP.
CA loading happens before any send window. Actual certificate/hostname validation
is delegated to CPython/OpenSSL, not simulated success flags or manual crypto.
[Python3.11 SSL contexts](https://docs.python.org/3.11/library/ssl.html#ssl.SSLContext),
[nonblocking TLS](https://docs.python.org/3.11/library/ssl.html#notes-on-non-blocking-sockets).

## Exact request, direct connection and response bounds

Only the exact `TokenRequest` profile emitted by the frozen exchange is accepted:
configured endpoint, POST, verified TLS, no redirects/ambient auth/proxies, exactly
five seconds and32768response bytes. Headers must be exactly Content-Type form,
Accept JSON and Basic Authorization. Basic bytes are bounded/canonical and contain
the form-encoded pinned client ID plus a bounded canonical encoded private secret;
control characters and header injection fail before socket allocation. The form
is bounded8192bytes and canonical with exactly one ordered grant_type, code,
redirect_uri and verifier; fixed authorization_code, exact pinned redirect and
canonical32-byte S256 verifier shape. No cookie/default auth/proxy/config API is
called. Host, Content-Length and Connection:close are generated internally.

There is one nonblocking AF_INET/SOCK_STREAM socket and one connect_ex to the
literal address/port. Pending connect waits for readiness then checks SO_ERROR.
The context wraps that same socket without an automatic blocking handshake.
SSLWantRead/SSLWantWrite waits use select readiness; partial sends/reads continue
on the same connection, never as a new request. No redirects/retries, HTTP
connection pool, cookies, compression negotiation or external transport hook.
[Numeric socket addresses/connect](https://docs.python.org/3.11/library/socket.html#socket.socket.connect_ex),
[select timeout/readiness](https://docs.python.org/3.11/library/select.html#select.select).

The deliberately narrow HTTP parser accepts only literal HTTP/1.1 200 OK,
Content-Length1–32768 and no Transfer-Encoding, Location or non-identity content
encoding. No chunked/close-delimited/interim/HTTP2 response support is claimed.
Header reading is one byte at a time until CRLFCRLF, capped8192aggregate bytes,
16fields,512bytes/field line and256bytes/value, with ASCII token names and no
duplicates, folding or controls. Body reads request at most4096bytes and never
more than the remaining declared length. Truncation/oversize declaration fails;
there is no read-to-EOF allocation. Any trailing data after the declared single
message is discarded by immediate connection closure; it cannot form a second
response/request. Exchange's existing closed JSON/cache-header validation still
runs afterward. TLS library internal handshake/record buffers are library-owned
and are not claimed to equal these application header/body caps.

All public objects/errors have fixed redaction. No wire/header/body/token/secret
logging exists. Python immutable request copies cannot be securely erased; they
remain private to the send lifetime. In finally, exactly one close is attempted
on the currently owning socket: TLS socket after wrap transfer, raw socket before
transfer/failure. There is no unwrap/close_notify handshake, linger change or
retrying close. Cleanup errors are suppressed to preserve fixed outcomes; no
OS-level descriptor-release proof or zero-time close guarantee is inferred from
simulators. CPython wrap_socket owns cleanup of any internally created wrapper
on its own construction failure; the retained raw handle is then closed safely.

## Five-second budget and honest capability limit

Each send establishes one monotonic start+5 deadline. Request validation, connect,
TLS handshake, partial send, header and body progress all share it. Every wait
receives only the remaining time; progress never resets it. Time is checked
before/after each operation, rejecting nonfinite/backward time and any completion
at/after the deadline. No late result is accepted. Numeric address custody avoids
an ambient blocking DNS lookup; all socket I/O is nonblocking.

This is a **cooperative overall I/O deadline, not a hard wall-clock/preemptive
execution bound**. Scheduler stalls, socket allocation/wrap/close, OpenSSL
certificate-processing CPU and trusted monotonic/select implementation calls
cannot be interrupted by pure Python deadline checks. They may return late, after
which the result is rejected and cleanup attempted. A requirement to terminate
CPU/OS execution at exactly5seconds needs separately owned killable-process and
descriptor-lifetime supervision or another admitted preemptive transport; this
slice does not implement or claim that capability. No thread timeout background
request, global timeout/network setting, alarm or system-policy change is used.

## Actual focused evidence

Retained core Python, one initial invocation:

```text
python -B -m unittest tests.contracts.identity.test_oidc_token_transport -v
```

Capture34d786: **12 passed in0.089seconds**, exit0. All socket allocation,
SSLContext construction, connect/TLS/send/recv/readiness and monotonic time were
patched with deterministic local simulators. A dummy CA marker is never parsed as
a certificate. DNS is separately patched to refuse and asserted unused. No real
socket or certificate store was opened.

An additional targeted method
`TransportTests.test_cumulative_connect_and_tls_deadline_is_not_reset_between_phases`
passed in0.005seconds, exit0 (a2f165): simulated connect consumes3seconds and TLS
another2, so no request bytes may be sent and the owning TLS socket closes once.
This was one new affected test, not a rerun of the unchanged initial suite.
The final test file has13methods; a cleanup of a redundant patch-construction
expression changes no simulator behavior. No other suite or runtime proof ran.

Coverage: exact request/TLS constructor commands/SNI/address and no DNS; disabled/
bad address/endpoint pins allocate no socket; request flags/method/endpoint/form/
headers refused before allocation; connect refusal/SO_ERROR/timeout close raw once;
certificate exception and wrap failure redact details/close correct owner once;
WantRead/WantWrite and partial send; cumulative phase deadline and delayed read;
redirect/aggregate headers/field count/line-value/declared-body overflow refusal
before body reading; exact32768body acceptance/truncation/HTTP2 ALPN refusal.

## Handoff gates

Main owns review, required CI and any future controlled proof. Before mounting:
qualify exact Python/OpenSSL builds; admit endpoint-to-address and CA custody with
rotation/outage semantics; observe pinned Pocket ID HTTP framing/ALPN/client auth;
provide the separate private credential source/browser/issuer-key adapters; prove
real TLS chain/hostname failure, no DNS/proxy/redirect fallback, deadline/cleanup
and redacted failures under an explicitly released bounded window. If the
provider requires unsupported framing/address policy, return that exact gap;
do not weaken limits or silently switch libraries/providers. No app route,
credential source, issuer, local owner/session or production passage is enabled.

No actual network/listener/issuer/credential/account/config/runtime service,
installation, dependency/env/lock change, WSL or Git occurred. Only official
Python public documentation reads used the internet. All simulated operations
finished synchronously; no worker/socket/background activity remains.
