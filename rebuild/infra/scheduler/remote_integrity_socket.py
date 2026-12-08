"""Fixed integrity stream over an exclusively transferred connected socket.

No socket construction/connect/listen/address API. Plain sockets only; TLS
close-notify, peer enrollment and credential acquisition belong to other adapters.
"""
import os
import select
import socket
import struct
import threading
import time

from infra.scheduler.remote_integrity_framing import PeerBinding, StreamClosed, binding_digest

POLL_SECONDS = 0.02
MAX_IO_BYTES = 73732


class SocketStreamError(ValueError):
    def __init__(self):
        super().__init__('Fixed connected integrity socket refused.')


def require(ok):
    if ok is not True:
        raise SocketStreamError()


class ConnectedIntegritySocket:
    """Caller transfers exclusive ownership of one exact, already-connected socket.

    current_peer is trusted independently authenticated metadata, not data read
    from the wire. It must stay bounded, current and callable after socket close.
    No alias/duplicated handle or other reader/writer may operate this socket.
    Constructor failure leaves ownership with caller. Success transfers it here.
    """
    def __init__(self, connected_socket, binding, *, expected_binding_sha256,
                 deadline_ns, current_peer, clock=time.monotonic_ns):
        require(type(connected_socket) is socket.socket)
        require(type(binding) is PeerBinding and type(expected_binding_sha256) is str
            and binding_digest(binding)==expected_binding_sha256)
        require(type(deadline_ns) is int and 0<deadline_ns<=2**63-1)
        now=clock();require(type(now) is int and 0<=now<deadline_ns<=now+1000000000)
        require(binding_digest(current_peer())==expected_binding_sha256)
        require(connected_socket.fileno()>=0 and connected_socket.getsockopt(socket.SOL_SOCKET,socket.SO_TYPE)==socket.SOCK_STREAM)
        connected_socket.getpeername()  # Positive connected-state query, never used for targeting/authentication.
        linger_format='@HH' if os.name=='nt' else '@ii'
        linger=connected_socket.getsockopt(socket.SOL_SOCKET,socket.SO_LINGER,struct.calcsize(linger_format))
        require(struct.unpack(linger_format,linger)[0]==0)  # Blocking linger is not admitted.
        self._socket=connected_socket
        self._binding=binding;self._pin=expected_binding_sha256;self._peer=current_peer
        self._clock=clock;self._deadline=deadline_ns;self._last=now
        self._lock=threading.RLock();self._closing=False;self._closed=False;self._finished=False
        self._close_attempts=0
        connected_socket.setblocking(False)  # Exclusive ownership, no ambient socket timeout.

    @property
    def close_attempts(self):
        return self._close_attempts

    def peer_binding(self):
        value=self._peer()
        require(binding_digest(value)==self._pin)
        return value

    def _check(self, deadline_ns, canceled):
        require(not self._closing and type(deadline_ns) is int and 0<deadline_ns<=self._deadline)
        now=self._clock();require(type(now) is int and self._last<=now<deadline_ns)
        self._last=now
        require(canceled() is False)
        self.peer_binding()
        require(self._socket.fileno()>=0)
        return now

    def _wait(self, writing, deadline_ns, canceled):
        while True:
            now=self._check(deadline_ns,canceled)
            timeout=min(POLL_SECONDS,(deadline_ns-now)/1000000000)
            try:
                readable,writable,exceptional=select.select(
                    [] if writing else [self._socket],[self._socket] if writing else [],[self._socket],timeout)
            except InterruptedError:
                continue
            self._check(deadline_ns,canceled)
            require(not exceptional)
            if readable or writable:return

    def read(self, size, deadline_ns, canceled):
        with self._lock:
            require(type(size) is int and 1<=size<=MAX_IO_BYTES)
            while True:
                self._wait(False,deadline_ns,canceled)
                try:
                    result=self._socket.recv(size)
                except (BlockingIOError,InterruptedError):
                    continue  # Same I/O operation, no reconnect or request replay.
                self._check(deadline_ns,canceled)
                require(type(result) is bytes and len(result)<=size)
                return result

    def write(self, data, deadline_ns, canceled):
        with self._lock:
            require(type(data) is bytes and 0<len(data)<=MAX_IO_BYTES)
            require(not self._finished)
            while True:
                self._wait(True,deadline_ns,canceled)
                try:
                    count=self._socket.send(data)
                except (BlockingIOError,InterruptedError):
                    continue
                self._check(deadline_ns,canceled)
                require(type(count) is int and 0<count<=len(data))
                return count

    def finish_write(self, deadline_ns, canceled):
        with self._lock:
            self._check(deadline_ns,canceled);require(not self._finished)
            self._finished=True  # Uncertain shutdown is never retried.
            self._socket.shutdown(socket.SHUT_WR)
            self._check(deadline_ns,canceled)

    def close(self):
        # Cleanup is independent of revoked identity/cancel/deadline and only
        # touches the exact transferred socket object, never a guessed fd/PID.
        with self._lock:
            if self._closing:return StreamClosed(self._binding.connection_id,self._closed)
            self._closing=True;self._close_attempts+=1
            try:
                self._socket.close()
                self._closed=self._socket.fileno()==-1
            except BaseException:
                self._closed=False
                raise
            return StreamClosed(self._binding.connection_id,self._closed)
