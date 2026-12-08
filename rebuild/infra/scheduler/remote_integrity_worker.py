"""Fixed supplied-byte exchange over an independently bound, caller-owned port.

No endpoints, commands, file acquisition, process launcher or scheduler discovery.
The included real transport is in-memory; external authenticated ports are trusted
adapters and must provide the same bounded, current-binding settlement semantics.
"""
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
from itertools import islice
import json
import re
import threading
import time
from typing import Protocol
from uuid import UUID, uuid4

from services.worker.hatchet_contracts import Binding, DispatchSpec
from services.worker.integrity_entry import admit_declaration
from services.worker.integrity_fixture import evaluate_integrity

MAX_ARTIFACT_BYTES = 65536
MAX_HEADER_BYTES = 6144
MAX_RECEIPT_BYTES = 8192
SHA = re.compile(r'[0-9a-f]{64}', re.ASCII)


class RemoteIntegrityError(ValueError):
    def __init__(self, code):
        super().__init__('Fixed remote integrity exchange refused.')
        self.code = code


def _need(ok, code='invalid_input'):
    if ok is not True:
        raise RemoteIntegrityError(code)


def _json(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode('ascii')


def _sha(value):
    return hashlib.sha256(value).hexdigest()


def _digest(value):
    return type(value) is str and SHA.fullmatch(value) is not None


def _plain(record, cls, keys):
    _need(type(record) is cls)
    values=object.__getattribute__(record,'__dict__')
    _need(type(values) is dict and len(values)==len(keys))
    captured=tuple(islice(values,len(keys)+1))
    _need(all(type(k) is str for k in captured) and set(captured)==set(keys))
    return dict.copy(values)


def _binding(value):
    b=_plain(value,Binding,('tenant_id','workflow_id','workflow_version_id','workflow_name','namespace'))
    _need(all(type(b[k]) is UUID for k in ('tenant_id','workflow_id','workflow_version_id')))
    _need(type(b['workflow_name']) is str and type(b['namespace']) is str)
    return Binding(**b)


def _spec(value):
    d=_plain(value,DispatchSpec,('run_id','dispatch_key','input_hash','generation','created_at'))
    _need(type(d['created_at']) is datetime and d['created_at'].tzinfo is timezone.utc)
    _need(type(d['run_id']) is UUID and type(d['dispatch_key']) is str and _digest(d['input_hash'])
        and type(d['generation']) is int)
    return DispatchSpec(**d)


@dataclass(frozen=True, slots=True)
class WorkerIdentity:
    binding: Binding
    worker_id: UUID
    instance_id: UUID
    epoch: int


def _identity(value):
    _need(type(value) is WorkerIdentity)
    binding=_binding(value.binding)
    _need(type(value.worker_id) is UUID and type(value.instance_id) is UUID
        and type(value.epoch) is int and 1<=value.epoch<=2**31-1)
    return WorkerIdentity(binding,value.worker_id,value.instance_id,value.epoch)


def identity_digest(value):
    i=_identity(value);b=i.binding
    return _sha(_json({'schema':'bound-integrity-worker-v1','tenant':str(b.tenant_id),
        'workflow':str(b.workflow_id),'version':str(b.workflow_version_id),'namespace':b.namespace,
        'workflow_name':b.workflow_name,'worker':str(i.worker_id),'instance':str(i.instance_id),'epoch':i.epoch}))


@dataclass(frozen=True, slots=True)
class AttemptLease:
    dispatch: DispatchSpec
    attempt_id: UUID
    fence: int
    expires_ns: int
    manifest_sha256: str


def _lease(value):
    _need(type(value) is AttemptLease)
    spec=_spec(value.dispatch)
    _need(type(value.attempt_id) is UUID and type(value.fence) is int
        and value.fence==spec.generation+1 and 1<=value.fence<=2
        and type(value.expires_ns) is int and 1<=value.expires_ns<=2**63-1 and _digest(value.manifest_sha256))
    return AttemptLease(spec,value.attempt_id,value.fence,value.expires_ns,value.manifest_sha256)


def lease_digest(value):
    a=_lease(value);d=a.dispatch
    return _sha(_json({'schema':'bound-integrity-attempt-v1','run':str(d.run_id),'dispatch':d.dispatch_identity,
        'key':d.dispatch_key,'input':d.input_hash,'generation':d.generation,
        'created':d.created_at.isoformat(),'attempt':str(a.attempt_id),'fence':a.fence,
        'expires_ns':a.expires_ns,'manifest':a.manifest_sha256}))


@dataclass(frozen=True, slots=True)
class Request:
    request_id: UUID
    worker_sha256: str
    lease_sha256: str
    declaration: bytes
    artifact: bytes


def _request(value):
    _need(type(value) is Request and type(value.request_id) is UUID
        and _digest(value.worker_sha256) and _digest(value.lease_sha256)
        and type(value.declaration) is bytes and 0<len(value.declaration)<=4096
        and type(value.artifact) is bytes and len(value.artifact)<=MAX_ARTIFACT_BYTES)
    manifest,size=admit_declaration(value.declaration)
    _need(size==len(value.artifact) and manifest.limits.input_bytes<=MAX_ARTIFACT_BYTES)
    return manifest


def encode_request(value):
    _request(value)
    header=_json({'schema':1,'request':str(value.request_id),'worker':value.worker_sha256,
        'lease':value.lease_sha256,'declaration':value.declaration.decode('ascii')})
    _need(len(header)<=MAX_HEADER_BYTES)
    return len(header).to_bytes(4,'big')+header+value.artifact


def _document(raw):
    def pairs(items):
        result={}
        for key,value in items:
            _need(key not in result);result[key]=value
        return result
    def reject(_):raise RemoteIntegrityError('invalid_input')
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=reject)


def _decode_request(packet):
    _need(type(packet) is bytes and 4<len(packet)<=4+MAX_HEADER_BYTES+MAX_ARTIFACT_BYTES)
    n=int.from_bytes(packet[:4],'big');_need(0<n<=MAX_HEADER_BYTES and 4+n<=len(packet))
    h=_document(packet[4:4+n]);_need(type(h) is dict and set(h)=={'schema','request','worker','lease','declaration'})
    _need(type(h['schema']) is int and h['schema']==1 and type(h['request']) is str and type(h['declaration']) is str)
    request_id=UUID(h['request']);_need(str(request_id)==h['request'])
    request=Request(request_id,h['worker'],h['lease'],h['declaration'].encode('ascii'),packet[4+n:])
    _request(request)
    _need(encode_request(request)==packet)
    return request


def decode_request(packet):
    result=None
    try:
        result=_decode_request(packet)
    except Exception:
        pass
    if result is None:
        raise RemoteIntegrityError('invalid_input')
    return result


@dataclass(frozen=True, slots=True)
class Settlement:
    worker_sha256: str
    lease_sha256: str
    state: str
    channel_id: UUID
    closed: bool


class ExchangePort(Protocol):
    # A real network adapter must independently authenticate/bind this identity,
    # enforce bounded completion, and settle only its exact owned channel/process.
    channel_id: UUID
    def peer_identity(self) -> WorkerIdentity: ...
    def exchange(self, packet: bytes, deadline_ns: int) -> bytes: ...
    def close(self) -> Settlement: ...


class RemoteIntegrityWorker:
    """Actual fixed worker state machine, one run, two explicit fenced attempts."""
    def __init__(self, identity, lease, *, expected_identity_sha256, clock=time.monotonic_ns):
        self._identity=_identity(identity);self._lease=_lease(lease)
        _need(_digest(expected_identity_sha256) and identity_digest(self._identity)==expected_identity_sha256,'identity')
        self._clock=clock;self._last_ns=-1;self._lock=threading.RLock()
        self._used=False;self._canceled=False;self._channels=set();self.executions=0

    def _now(self):
        now=self._clock()
        _need(type(now) is int and 0<=now<=2**63-1 and now>=self._last_ns,'clock')
        self._last_ns=now;return now

    def _state(self):
        if self._canceled:return 'canceled'
        if self._now()>=self._lease.expires_ns:return 'expired'
        return 'current'

    @property
    def active_channels(self):
        with self._lock:return len(self._channels)

    def cancel(self, expected_lease_sha256):
        with self._lock:
            _need(expected_lease_sha256==lease_digest(self._lease),'stale')
            self._canceled=True

    def advance(self, lease, *, prior_settled):
        next_lease=_lease(lease)
        with self._lock:
            old=self._lease
            _need(prior_settled is True and not self._channels and old.dispatch.generation==0
                and next_lease.dispatch.generation==1 and next_lease.fence==old.fence+1
                and next_lease.dispatch.run_id==old.dispatch.run_id
                and next_lease.dispatch.dispatch_key==old.dispatch.dispatch_key
                and next_lease.attempt_id!=old.attempt_id,'stale')
            self._lease=next_lease;self._used=False;self._canceled=False

    def handle(self, packet):
        request=decode_request(packet);manifest=_request(request)
        with self._lock:
            _need(request.worker_sha256==identity_digest(self._identity),'identity')
            _need(request.lease_sha256==lease_digest(self._lease),'stale')
            _need(self._state()=='current','expired_or_canceled')
            _need(not self._used,'duplicate')
            _need(manifest.manifest_sha256==self._lease.manifest_sha256
                and _sha(request.artifact)==self._lease.dispatch.input_hash,'artifact')
            self._used=True  # Burn before evaluation: uncertain delivery never authorizes retry.
            self.executions+=1
            result=evaluate_integrity(manifest,request.artifact)
            receipt=_json({'schema':1,'request':str(request.request_id),'packet_sha256':_sha(packet),
                'worker':identity_digest(self._identity),'lease':lease_digest(self._lease),
                'dispatch':self._lease.dispatch.dispatch_identity,'fence':self._lease.fence,
                'evaluation':_document(result)})
            _need(len(receipt)<=MAX_RECEIPT_BYTES,'output_limit')
            return receipt


class BoundInMemoryChannel:
    """One caller-owned actual memory exchange; no discovery or network binding."""
    def __init__(self, worker, *, expected_identity_sha256):
        _need(type(worker) is RemoteIntegrityWorker)
        self._worker=worker;self.channel_id=uuid4();self._closed=False;self._settled=None
        with worker._lock:
            _need(identity_digest(worker._identity)==expected_identity_sha256,'identity')
            _need(len(worker._channels)<2,'capacity')
            worker._channels.add(self.channel_id)

    def peer_identity(self):
        _need(not self._closed,'disconnected')
        return _identity(self._worker._identity)

    def exchange(self, packet, deadline_ns):
        _need(not self._closed and type(deadline_ns) is int,'disconnected')
        with self._worker._lock:
            _need(self.channel_id in self._worker._channels and self._worker._now()<deadline_ns,'deadline')
        return self._worker.handle(packet)

    def close(self):
        with self._worker._lock:
            if self._closed:return self._settled
            self._closed=True
            self._worker._channels.remove(self.channel_id)
            # State sampling can fail; the channel is still physically closed.
            self._settled=Settlement(identity_digest(self._worker._identity),lease_digest(self._worker._lease),
                self._worker._state(),self.channel_id,True)
            return self._settled


@dataclass(frozen=True, slots=True)
class ExchangeResult:
    status: str
    receipt: bytes | None
    cleanup_resolved: bool
    delivery: str


def exchange_integrity(port, request, lease, *, expected_identity_sha256, clock=time.monotonic_ns):
    """One send, verify digest independently, then require final bound settlement.

    Timings require a trusted bounded port; this synchronous API is not a hard
    interrupt mechanism. CPU/memory declarations remain unmeasured. No retry.
    """
    status='invalid_input';delivery='not_sent';receipt=None;cleanup=False;control=None;owned_channel=None
    try:
        owned_channel=port.channel_id;_need(type(owned_channel) is UUID,'identity')
        admitted=_lease(lease);manifest=_request(request);packet=encode_request(request)
        _need(_digest(expected_identity_sha256) and request.worker_sha256==expected_identity_sha256,'identity')
        _need(request.lease_sha256==lease_digest(admitted),'stale')
        _need(identity_digest(port.peer_identity())==expected_identity_sha256,'identity')
        started=clock();_need(type(started) is int and 0<=started<=2**63-1,'clock')
        deadline=started+manifest.limits.wall_time_ms*1000000
        delivery='uncertain';status='exchange_refused_or_lost'
        reply=port.exchange(packet,deadline)
        now=clock();_need(type(now) is int and started<=now<deadline,'deadline')
        _need(type(reply) is bytes and len(reply)<=MAX_RECEIPT_BYTES,'receipt')
        expected={'schema':1,'request':str(request.request_id),'packet_sha256':_sha(packet),
            'worker':expected_identity_sha256,'lease':lease_digest(admitted),
            'dispatch':admitted.dispatch.dispatch_identity,'fence':admitted.fence,
            'evaluation':_document(evaluate_integrity(manifest,request.artifact))}
        _need(reply==_json(expected),'receipt')
        receipt=reply;delivery='replied';status='verified'
    except BaseException as error:
        if isinstance(error,(KeyboardInterrupt,SystemExit)):control=error
    finally:
        try:
            settled=port.close()
            _need(type(settled) is Settlement and type(settled.channel_id) is UUID
                and type(owned_channel) is UUID and settled.channel_id==owned_channel and settled.closed is True
                and _digest(settled.worker_sha256) and _digest(settled.lease_sha256)
                and type(settled.state) is str and settled.state in ('current','canceled','expired'),'cleanup')
            cleanup=True
            if status=='verified':
                finished=clock()
                if type(finished) is not int or not started<=finished<deadline:status='deadline'
                elif settled.worker_sha256!=expected_identity_sha256:status='identity_changed'
                elif settled.lease_sha256!=lease_digest(admitted):status='stale'
                elif settled.state!='current':status='canceled_or_expired'
        except BaseException as error:
            cleanup=False
            if status=='verified':status='cleanup_unresolved'
            if isinstance(error,(KeyboardInterrupt,SystemExit)) and control is None:control=error
    if control is not None:raise control
    return ExchangeResult(status,receipt if status=='verified' and cleanup else None,cleanup,delivery)
