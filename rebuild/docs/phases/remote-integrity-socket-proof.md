# Connected local socket adapter for the fixed integrity exchange

8 December 2026. Implemented and verified with one completed benign owned local socketpair exchange. Independent source review pending. Only the new socket adapter, focused tests and this proof changed. Existing framing/worker interfaces, dependencies, scheduler state and generated sources remain unchanged. No live endpoint, address selection, SSH, credentials, enrollment, deployment, process launch, database, Git/GitHub/CI or package installation occurred.

## Caller-owned connected socket and identity

ConnectedIntegritySocket accepts an exact plain socket.socket already connected by trusted caller code. It contains no socket construction, listener, connect, hostname, port, shell or command API. Caller transfers exclusive ownership on successful construction; failure leaves ownership with the caller. No duplicated descriptor/handle, other socket reader/writer or outside owner may mutate the same socket. Exact type admission excludes SSLSocket and custom socket subclasses; this implementation does not claim TLS close-notify/EOF support.

Construction verifies stream type, a live descriptor and positive getpeername connected state; the returned address is not used for targeting or authentication. It refuses enabled SO_LINGER so a positive close is not allowed to block on a configured linger interval. Socket becomes nonblocking under the transferred ownership. The adapter retains the exact object, never reconstructs an fd or performs a guessed/global close.

Existing PeerBinding/independent digest pins connection UUID, workflow/worker instance identity and lease. A trusted caller current_peer callback independently supplies authenticated current metadata at both endpoints. Its digest must match before construction and around every I/O; it remains inspectable after physical close for the inherited framing verifier. No bytes on the socket enroll themselves as an authenticated peer. The actual test uses explicitly pinned synthetic metadata, not TLS, OS peer attestation or production identity. Enrollment/current registry/channel authentication remains a separate integration prerequisite.

## Bounded wait and single framed use

Read/write/finish_write implement the existing EstablishedStream seam, so request decoding, artifact digest calculation, receipt verification, framing limits, one request/response, half-close/EOF and worker fences remain shipped code. The adapter enforces exact integer/bytes input types and bounded I/O sizes; partial send/recv are returned to the framing loop. Zero send, invalid type/size, deadline extension and use after write shutdown refuse. EOF is only recv returning exact empty bytes.

All I/O uses nonblocking recv/send and select readiness polling, at most20ms or the remaining inherited deadline per wait. The fixed admission ceiling is one second from constructor clock sample. Each operation can shorten that absolute deadline but never extend it. Clock must remain exact integer/nonnegative/nondecreasing and strictly before expiry; cancellation must remain exactFalse. Current peer, cancellation and clock are checked before and after every readiness wait and successful syscall. Interrupted/would-block calls continue the same bounded operation; there is no reconnect or request replay. Polling observes cancellation within a wait slice plus OS scheduling/callback overhead, not a hard realtime guarantee. No cross-host clock-domain equivalence is assumed.

The current-peer/cancel/clock callbacks are trusted bounded local observations. An arbitrary blocking callback, hostile OS, aliased socket or socket option mutation is outside this adapter's premises; Python checks cannot preempt them. The readiness+nonblocking path bounds stalled peer I/O without relying on ambient socket timeouts. A serialized lock prevents concurrent adapter mutation; another operation may hold it only until its inherited<=1second ceiling under these premises.

finish_write performs one SHUT_WR after checks and burns its write-finished flag before shutdown, so uncertain shutdown cannot be retried. It preserves the receive direction required by the existing one-frame EOF protocol. There is no full shutdown before receipt acquisition. Unsupported socket/OS shutdown semantics refuse rather than weakening EOF verification or silently treating TLS as a plain socket.

## Positive exact close and uncertain cleanup

close is independent of cancellation/deadline/identity revocation and touches only the transferred socket object. It records its one attempt before invoking socket.close. Success requires the same object report fileno==-1; repeated calls return the same typed StreamClosed connection result without another close syscall. A failed close remains unknown, retains the socket reference, propagates the failure and cannot be repaired into success by automatic retry. Framing/worker logic independently requires exact connection UUID closure, local current-binding/deadline checks and worker channel settlement before output disclosure. Socket closure alone does not settle a remote process or grant current authority.

## Executed verification and teardown chronology

Focused command, existing interpreter with rebuild on import path:

```text
PYTHONPATH=. python -B -m unittest discover -s tests/contracts/scheduler -p test_remote_integrity_socket.py -v
```

Initial sandboxed invocation stalled in the first socketpair case before a result and was explicitly interrupted; it exited1 without test evidence. Its exact stalled subcall was not reported, and no success/positive teardown is attributed to that interrupted attempt. No remaining command session was reported. The same narrow module then used the supported approval route for owned local IPC. **Approved run:7 tests PASS,0.031s, exit0.** No unchanged sandbox retry or broader test/install occurred.

One completed actual socketpair scope owns both connected endpoints and one server thread. It runs existing real RemoteIntegrityWorker/BoundInMemoryChannel/Framing/StreamExchangePort and the new socket adapter, with actual fixed supplied-byte digest calculation and independently verified response. Both endpoints use the same explicit admitted synthetic connection metadata, no addresses or external authentication. Server result response_written and client verified were observed; worker executions1, active_channels0, server thread joined/not alive, both socket fileno values-1 and each adapter close_attempts1. Finally invokes only idempotent owned adapter close and bounded thread join; assertions after finally confirm no second close attempt. No listener or child process was created by production adapter code. On Windows the standard-library socketpair implementation may use temporary loopback internals; this is local owned IPC evidence, not remote-network qualification.

Six additional deterministic cases use fake exact socket objects/readiness/clock only: partial send/recv, one SHUT_WR, EOF and no write after finish; stalled-read deadline and20ms poll ceiling; cancellation/current peer rebound/backward clock; failed close unknown with no retry; disconnected/enabled-linger/non-socket admission; invalid bool/oversize/mutable input and deadline extension. These synthetic checks are not measurements of hostile-network scheduling, TLS or OS failure behavior. The genuine socketpair case demonstrates positive real teardown; fake unknown close correctly remains unknown.

Main owns independent review/integration/required CI. Remaining work includes production authenticated connection/enrollment/current registry, concrete TLS shutdown adapter, durable authority/recovery, actual remote resource/process/network failure and cleanup qualification. TLS close-notify and half-close/EOF interaction are explicitly unresolved and excluded by exact plain-socket admission. No existing data or credentials were accessed; no socket/listener/thread remains active from the completed owned exchange. Stop at the three-file frozen handoff.
