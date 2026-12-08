"""One bounded exchange on already established, independently bound streams."""
from dataclasses import dataclass
import time
from typing import Protocol
from uuid import UUID

from infra.scheduler import remote_integrity_worker as worker

MAX_REQUEST = 4 + worker.MAX_HEADER_BYTES + worker.MAX_ARTIFACT_BYTES
MAX_RESPONSE = worker.MAX_RECEIPT_BYTES + 1024


class FramingError(ValueError):
    def __init__(self):
        super().__init__('Fixed integrity stream exchange refused.')


def require(ok):
    if ok is not True:
        raise FramingError()


@dataclass(frozen=True, slots=True)
class PeerBinding:
    connection_id: UUID
    identity: worker.WorkerIdentity
    lease_sha256: str


@dataclass(frozen=True, slots=True)
class StreamClosed:
    connection_id: UUID
    closed: bool


class EstablishedStream(Protocol):
    """Trusted adapter must interrupt I/O at deadline/cancel, including close.

    peer_binding remains available for current observation after physical close.
    read returns at most size bytes, b'' only at EOF. finish_write half-closes
    this direction, preserving the reverse direction. close owns this stream
    only and returns an independently observed exact connection receipt.
    """
    def peer_binding(self) -> PeerBinding: ...
    def read(self, size: int, deadline_ns: int, canceled) -> bytes: ...
    def write(self, data: bytes, deadline_ns: int, canceled) -> int: ...
    def finish_write(self, deadline_ns: int, canceled) -> None: ...
    def close(self) -> StreamClosed: ...


def binding_digest(binding):
    require(type(binding) is PeerBinding and type(binding.connection_id) is UUID)
    require(type(binding.lease_sha256) is str and worker.SHA.fullmatch(binding.lease_sha256) is not None)
    identity=worker.identity_digest(binding.identity)
    return worker._sha(worker._json({'schema':1,'connection':str(binding.connection_id),
        'worker':identity,'lease':binding.lease_sha256}))


class Framing:
    def __init__(self, stream, binding, *, expected_binding_sha256, deadline_ns,
                 canceled=lambda: False, clock=time.monotonic_ns):
        require(type(expected_binding_sha256) is str and binding_digest(binding)==expected_binding_sha256)
        require(type(deadline_ns) is int and 0<deadline_ns<=2**63-1)
        self.stream=stream;self.binding=binding;self.pin=expected_binding_sha256
        self.deadline=deadline_ns;self.canceled=canceled;self.clock=clock;self.last=-1
        self.used=False;self.closed=False;self.cleanup=False

    def check(self):
        now=self.clock();require(type(now) is int and self.last<=now<self.deadline and now>=0)
        self.last=now
        require(self.canceled() is False)
        require(binding_digest(self.stream.peer_binding())==self.pin)

    def read_exact(self, size):
        result=bytearray()
        while len(result)<size:
            self.check()
            part=self.stream.read(size-len(result),self.deadline,self.canceled)
            require(type(part) is bytes and 0<len(part)<=size-len(result))
            result.extend(part);self.check()
        return bytes(result)

    def receive(self, maximum):
        size=int.from_bytes(self.read_exact(4),'big');require(0<size<=maximum)
        result=self.read_exact(size)
        self.check();extra=self.stream.read(1,self.deadline,self.canceled)
        require(type(extra) is bytes and extra==b'');self.check()
        return result

    def send(self, data, maximum):
        require(type(data) is bytes and 0<len(data)<=maximum)
        value=len(data).to_bytes(4,'big')+data;offset=0
        while offset<len(value):
            self.check()
            count=self.stream.write(value[offset:],self.deadline,self.canceled)
            require(type(count) is int and 0<count<=len(value)-offset)
            offset+=count;self.check()
        self.stream.finish_write(self.deadline,self.canceled);self.check()

    def close(self):
        if self.closed:return self.cleanup
        self.closed=True
        result=self.stream.close()  # Independent cleanup even when clock/cancel refuses.
        self.cleanup=(type(result) is StreamClosed and type(result.connection_id) is UUID
            and result.connection_id==self.binding.connection_id and result.closed is True)
        return self.cleanup


class StreamExchangePort:
    """Adapts one framed stream to the existing independently verified client."""
    def __init__(self, framing):
        require(type(framing) is Framing)
        self.framing=framing;self.channel_id=framing.binding.connection_id;self.remote=None

    def peer_identity(self):
        self.framing.check()
        return self.framing.binding.identity

    def exchange(self, packet, deadline_ns):
        f=self.framing;require(not f.used and not f.closed)
        f.used=True;require(type(deadline_ns) is int)
        f.deadline=min(f.deadline,deadline_ns)
        request=worker.decode_request(packet)
        require(request.worker_sha256==worker.identity_digest(f.binding.identity)
            and request.lease_sha256==f.binding.lease_sha256)
        f.send(packet,MAX_REQUEST)
        raw=f.receive(MAX_RESPONSE)
        value=worker._document(raw)
        require(type(value) is dict and set(value)=={'schema','receipt','worker','lease','state'})
        require(type(value['schema']) is int and value['schema']==1 and type(value['receipt']) is str)
        require(value['worker']==request.worker_sha256 and value['lease']==request.lease_sha256)
        require(type(value['state']) is str and value['state'] in ('current','canceled','expired'))
        require(worker._json(value)==raw)
        self.remote=(value['worker'],value['lease'],value['state'])
        return value['receipt'].encode('ascii')

    def close(self):
        f=self.framing
        closed=f.close()
        require(closed and self.remote is not None)
        f.check()  # Recheck current authenticated binding/cancel/deadline after physical close.
        return worker.Settlement(*self.remote,self.channel_id,True)


@dataclass(frozen=True, slots=True)
class ServeResult:
    status: str
    cleanup_resolved: bool
    worker_cleanup_resolved: bool


def serve_one(framing, worker_channel):
    """Consume one request, settle worker channel, then send one bounded response.

    Worker channel is caller-owned and already identity-bound; no connection or
    process construction here. Its close and stream close are independently tried.
    """
    status='refused';local=False;remote=False;control=None;worker_close_attempted=False;owned_channel=None
    try:
        require(type(framing) is Framing and not framing.used and not framing.closed)
        framing.used=True
        owned_channel=worker_channel.channel_id;require(type(owned_channel) is UUID)
        require(worker.identity_digest(worker_channel.peer_identity())==worker.identity_digest(framing.binding.identity))
        packet=framing.receive(MAX_REQUEST);request=worker.decode_request(packet)
        require(request.worker_sha256==worker.identity_digest(framing.binding.identity)
            and request.lease_sha256==framing.binding.lease_sha256)
        receipt=worker_channel.exchange(packet,framing.deadline)
        require(type(receipt) is bytes and len(receipt)<=worker.MAX_RECEIPT_BYTES)
        worker_close_attempted=True
        settled=worker_channel.close()
        require(type(settled) is worker.Settlement and settled.closed is True
            and type(settled.channel_id) is UUID and settled.channel_id==owned_channel
            and settled.worker_sha256==request.worker_sha256 and settled.lease_sha256==request.lease_sha256
            and type(settled.state) is str and settled.state in ('current','canceled','expired'))
        remote=True
        framing.send(worker._json({'schema':1,'receipt':receipt.decode('ascii'),'worker':settled.worker_sha256,
            'lease':settled.lease_sha256,'state':settled.state}),MAX_RESPONSE)
        status='response_written'
    except BaseException as error:
        if isinstance(error,(KeyboardInterrupt,SystemExit)):control=error
    finally:
        if not worker_close_attempted:
            try:
                settled=worker_channel.close()
                remote=(type(settled) is worker.Settlement and settled.closed is True
                    and type(owned_channel) is UUID and type(settled.channel_id) is UUID and settled.channel_id==owned_channel)
            except BaseException as error:
                if isinstance(error,(KeyboardInterrupt,SystemExit)) and control is None:control=error
        try:
            local=framing.close()
            if status=='response_written':framing.check()
        except BaseException as error:
            status='refused'
            if isinstance(error,(KeyboardInterrupt,SystemExit)) and control is None:control=error
        if not local or not remote:status='cleanup_unresolved'
    if control is not None:raise control
    return ServeResult(status,local,remote)
