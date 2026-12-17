"""Bounded enrollment projection for the fixed, prequalified integrity lane.

Trusted observation ports do not issue credentials or construct a connection.
The caller supplies an already authenticated PrincipalContext. No job execution.
"""
from dataclasses import dataclass
from functools import wraps
import json
import threading
import time
from typing import Protocol
from uuid import UUID, uuid4

from infra.scheduler.remote_integrity_framing import PeerBinding, binding_digest
from infra.scheduler.remote_integrity_worker import WorkerIdentity, identity_digest, lease_digest, AttemptLease
from services.worker.hatchet_contracts import Binding
from services.api.streams import PrincipalContext

PROFILE = 'fixed-integrity-connected-socket-v1'
MAX_REQUESTS = 8
MAX_OBSERVATION_NS = 1000000000


class EnrollmentRefused(ValueError):
    def __init__(self):
        super().__init__('Fixed worker enrollment unavailable.')


def _need(ok):
    if ok is not True:raise EnrollmentRefused()


def _fixed(fn):
    @wraps(fn)
    def call(*args,**kwargs):
        failed=False
        try:
            value=fn(*args,**kwargs)
        except Exception:
            failed=True
        if failed:raise EnrollmentRefused()
        return value
    return call


def _uuid(value):
    _need(type(value) is UUID and type(value.int) is int and 0<value.int<2**128)
    return value.int


def _digest(value):
    _need(type(value) is str and len(value)==64 and all(c in '0123456789abcdef' for c in value))
    return value


def _integer(value):
    _need(type(value) is int and 1<=value<=2**63-1)
    return value


def _fields(value,cls,names):
    _need(type(value) is cls)
    return tuple(object.__getattribute__(value,name) for name in names)


def _plain(value,cls,names):
    _need(type(value) is cls)
    data=object.__getattribute__(value,'__dict__')
    _need(type(data) is dict and len(data)==len(names) and all(type(k) is str for k in data))
    _need(set(data)==set(names))
    return tuple(data[k] for k in names)


def _principal(value):
    principal,token=_plain(value,PrincipalContext,('principal_id','token_digest'))
    return PrincipalContext(UUID(int=_uuid(principal)),_digest(token))


def _peer_key(value):
    connection,identity,lease=_fields(value,PeerBinding,('connection_id','identity','lease_sha256'))
    scope,worker,instance,epoch=_fields(identity,WorkerIdentity,('binding','worker_id','instance_id','epoch'))
    tenant,workflow,version,name,namespace=_plain(scope,Binding,
        ('tenant_id','workflow_id','workflow_version_id','workflow_name','namespace'))
    _need(type(name) is str and type(namespace) is str and type(epoch) is int)
    key=(_uuid(connection),_uuid(tenant),_uuid(workflow),_uuid(version),name,namespace,
         _uuid(worker),_uuid(instance),epoch,_digest(lease))
    detached=_peer(key)
    binding_digest(detached)  # Reuse shipped exact worker/binding admission.
    return key


def _peer(key):
    connection,tenant,workflow,version,name,namespace,worker,instance,epoch,lease=key
    return PeerBinding(UUID(int=connection),WorkerIdentity(Binding(UUID(int=tenant),UUID(int=workflow),
        UUID(int=version),name,namespace),UUID(int=worker),UUID(int=instance),epoch),lease)


@dataclass(frozen=True, slots=True)
class PrincipalAuthority:
    principal_id: UUID
    generation: int
    profile: str
    worker_sha256: str
    lease_sha256: str
    allowed: bool


@dataclass(frozen=True, slots=True)
class AuthenticatedPeerObservation:
    binding: PeerBinding
    authentication_sha256: str
    observed_ns: int
    expires_ns: int
    current: bool


class CurrentEnrollmentAuthority(Protocol):
    def current(self, *, principal: PrincipalContext, profile: str,
                worker_sha256: str, lease_sha256: str) -> PrincipalAuthority: ...


class AuthenticatedPeerObserver(Protocol):
    def current(self, *, connection_id: UUID) -> AuthenticatedPeerObservation: ...


@dataclass(frozen=True, slots=True)
class EnrollmentRequest:
    request_id: UUID
    principal_generation: int


@dataclass(frozen=True, slots=True)
class EnrolledWorker:
    registry_id: UUID
    enrollment_id: UUID
    principal_id: UUID
    principal_generation: int
    profile: str
    worker_sha256: str
    peer_binding_sha256: str
    lease_sha256: str
    expires_ns: int


@dataclass(frozen=True, slots=True)
class EnrollmentProjection:
    enrollment: EnrolledWorker
    peer: PeerBinding
    metadata: bytes


class IntegrityEnrollment:
    @_fixed
    def __init__(self, prequalified_peer, lease, *, expected_binding_sha256,
                 expected_authentication_sha256, authority, peer_observer, clock=time.monotonic_ns):
        self._key=_peer_key(prequalified_peer)
        self._binding_sha=binding_digest(_peer(self._key))
        _need(self._binding_sha==_digest(expected_binding_sha256))
        _need(type(lease) is AttemptLease)
        self._lease_sha=lease_digest(lease)
        self._expires=_integer(lease.expires_ns)
        _need(self._key[-1]==self._lease_sha)
        self._worker_sha=identity_digest(_peer(self._key).identity)
        self._authentication=_digest(expected_authentication_sha256)
        self._authority,self._observer,self._clock=authority,peer_observer,clock
        self._lock=threading.RLock();self._revision=0;self._last_ns=-1
        self._registry=uuid4().int;self._seen=set();self._entry=None;self._retired=False;self._generations={}

    def _now(self):
        now=self._clock()
        _need(type(now) is int and 0<=now<=2**63-1)
        with self._lock:
            _need(self._last_ns<=now<self._expires)
            self._last_ns=now
        return now

    def _request(self,request):
        nonce,generation=_fields(request,EnrollmentRequest,('request_id','principal_generation'))
        return _uuid(nonce),_integer(generation)

    def _reserve(self,nonce):
        with self._lock:
            _need(not self._retired and nonce not in self._seen and len(self._seen)<MAX_REQUESTS)
            self._seen.add(nonce);self._revision+=1
            return self._revision

    def _observe(self,principal,generation):
        a=self._authority.current(principal=_principal(principal),profile=PROFILE,
            worker_sha256=self._worker_sha,lease_sha256=self._lease_sha)
        pid,gen,profile,worker,lease,allowed=_fields(a,PrincipalAuthority,
            ('principal_id','generation','profile','worker_sha256','lease_sha256','allowed'))
        _need(_uuid(pid)==principal.principal_id.int and _integer(gen)>0
            and type(profile) is str and profile==PROFILE and _digest(worker)==self._worker_sha
            and _digest(lease)==self._lease_sha and type(allowed) is bool)
        with self._lock:
            pid_int=principal.principal_id.int
            _need(gen>=self._generations.get(pid_int,gen))
            _need(pid_int in self._generations or len(self._generations)<MAX_REQUESTS)
            self._generations[pid_int]=gen
        _need(gen==generation and allowed is True)
        observation=self._observer.current(connection_id=UUID(int=self._key[0]))
        peer,auth,start,end,current=_fields(observation,AuthenticatedPeerObservation,
            ('binding','authentication_sha256','observed_ns','expires_ns','current'))
        _need(_peer_key(peer)==self._key and _digest(auth)==self._authentication and current is True)
        _need(type(start) is int and type(end) is int and 0<=start<end<=self._expires
            and end-start<=MAX_OBSERVATION_NS)
        now=self._now();_need(start<=now<end)
        return end

    def _projection(self,entry,expires):
        eid,pid,generation,original_expiry=entry
        enrolled=EnrolledWorker(UUID(int=self._registry),UUID(int=eid),UUID(int=pid),generation,
            PROFILE,self._worker_sha,self._binding_sha,self._lease_sha,min(expires,original_expiry))
        metadata=json.dumps({'schema_version':1,'profile':PROFILE,'registry_id':str(enrolled.registry_id),
            'enrollment_id':str(enrolled.enrollment_id),'principal_id':str(enrolled.principal_id),
            'principal_generation':generation,'worker_sha256':self._worker_sha,
            'peer_binding_sha256':self._binding_sha,'lease_sha256':self._lease_sha,
            'expires_ns':enrolled.expires_ns,'status':'current_observation'},
            sort_keys=True,separators=(',',':'),ensure_ascii=True).encode('ascii')
        _need(len(metadata)<=2048)
        return EnrollmentProjection(enrolled,_peer(self._key),metadata)

    @_fixed
    def enroll(self,principal,request):
        principal=_principal(principal);nonce,generation=self._request(request)
        revision=self._reserve(nonce)
        with self._lock:_need(self._entry is None)
        self._observe(principal,generation);expiry=self._observe(principal,generation)
        entry=(uuid4().int,principal.principal_id.int,generation,expiry)
        result=self._projection(entry,expiry)
        now=self._now()
        with self._lock:
            _need(not self._retired and self._revision==revision and self._entry is None
                and self._generations.get(principal.principal_id.int)==generation
                and now<expiry and self._last_ns<expiry)
            self._entry=entry;self._revision+=1
            return result

    @_fixed
    def project(self,principal,enrollment_id,*,principal_generation):
        principal=_principal(principal);eid=_uuid(enrollment_id);generation=_integer(principal_generation)
        with self._lock:
            entry=self._entry;revision=self._revision
            _need(not self._retired and entry is not None and entry[:3]==(eid,principal.principal_id.int,generation))
        self._observe(principal,generation);expiry=self._observe(principal,generation)
        result=self._projection(entry,expiry)
        now=self._now()
        with self._lock:
            _need(not self._retired and self._revision==revision and self._entry==entry
                and self._generations.get(principal.principal_id.int)==generation
                and now<entry[3] and now<expiry
                and self._last_ns<entry[3] and self._last_ns<expiry)
            return result

    @_fixed
    def retire(self,principal,enrollment_id,request):
        principal=_principal(principal);eid=_uuid(enrollment_id);nonce,generation=self._request(request)
        revision=self._reserve(nonce)
        with self._lock:
            entry=self._entry
            _need(entry is not None and entry[:2]==(eid,principal.principal_id.int) and generation>=entry[2])
        self._observe(principal,generation);self._observe(principal,generation)
        with self._lock:
            _need(not self._retired and self._revision==revision and self._entry==entry
                and self._generations.get(principal.principal_id.int)==generation)
            self._retired=True;self._revision+=1
        return json.dumps({'schema_version':1,'status':'retired','registry_id':str(UUID(int=self._registry)),
            'enrollment_id':str(UUID(int=eid))},sort_keys=True,separators=(',',':')).encode('ascii')
