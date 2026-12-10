"""Trusted single-record join for the fixed integrity enrollment ports.

The source is server-owned, atomic, bounded and current; DTOs are not credentials.
"""
from dataclasses import dataclass
from functools import wraps
from typing import Protocol
from uuid import UUID

from infra.scheduler.remote_integrity_enrollment import (
    PROFILE, MAX_OBSERVATION_NS, PrincipalAuthority, AuthenticatedPeerObservation)
from infra.scheduler.remote_integrity_framing import PeerBinding, binding_digest
from infra.scheduler.remote_integrity_worker import WorkerIdentity, identity_digest
from services.worker.hatchet_contracts import Binding
from services.api.streams import PrincipalContext


class ObserverRefused(ValueError):
    def __init__(self):super().__init__('Trusted integrity observation unavailable.')


def _need(ok):
    if ok is not True:raise ObserverRefused()


def _fixed(fn):
    @wraps(fn)
    def call(*a,**kw):
        failed=False
        try:result=fn(*a,**kw)
        except Exception:failed=True
        if failed:raise ObserverRefused()
        return result
    return call


def _uuid(v):
    _need(type(v) is UUID and type(v.int) is int and 0<v.int<2**128)
    return UUID(int=v.int)


def _hash(v):
    _need(type(v) is str and len(v)==64 and all(c in '0123456789abcdef' for c in v))
    return v


def _slots(v,cls,names):
    _need(type(v) is cls)
    return tuple(object.__getattribute__(v,k) for k in names)


def _plain(v,cls,names):
    _need(type(v) is cls)
    d=object.__getattribute__(v,'__dict__')
    _need(type(d) is dict and len(d)==len(names) and all(type(k) is str for k in d))
    _need(set(d)==set(names))
    return tuple(d[k] for k in names)


def _peer(v):
    cid,identity,lease=_slots(v,PeerBinding,('connection_id','identity','lease_sha256'))
    scope,wid,iid,epoch=_slots(identity,WorkerIdentity,('binding','worker_id','instance_id','epoch'))
    tenant,workflow,version,name,namespace=_plain(scope,Binding,
        ('tenant_id','workflow_id','workflow_version_id','workflow_name','namespace'))
    _need(type(name) is str and type(namespace) is str and len(name)<=256 and len(namespace)<=256)
    _need(type(epoch) is int and 1<=epoch<2**63)
    p=PeerBinding(_uuid(cid),WorkerIdentity(Binding(_uuid(tenant),_uuid(workflow),_uuid(version),
        name,namespace),_uuid(wid),_uuid(iid),epoch),_hash(lease))
    binding_digest(p)
    return p


@dataclass(frozen=True,slots=True)
class TrustedPeerRecord:
    revision: int
    principal_id: UUID
    principal_generation: int
    profile: str
    peer: PeerBinding
    authentication_sha256: str
    observed_ns: int
    expires_ns: int
    active: bool


class CurrentTrustedPeerRecord(Protocol):
    def read(self) -> TrustedPeerRecord:
        """Return one atomic current server-owned joined record, never client claims."""


def _record(value):
    revision,pid,generation,profile,peer,auth,start,end,active=_slots(value,TrustedPeerRecord,
        ('revision','principal_id','principal_generation','profile','peer',
         'authentication_sha256','observed_ns','expires_ns','active'))
    _need(type(revision) is int and 1<=revision<2**63
        and type(generation) is int and 1<=generation<2**63)
    _need(type(profile) is str and profile==PROFILE and type(active) is bool)
    _need(type(start) is int and type(end) is int and 0<=start<end<2**63
        and end-start<=MAX_OBSERVATION_NS)
    return TrustedPeerRecord(revision,_uuid(pid),generation,profile,_peer(peer),_hash(auth),start,end,active)


class TrustedEnrollmentObserver:
    """Implements both enrollment ports for one independently pinned record version.

    Replacement/revision change requires a newly qualified adapter, never auto-rebind.
    Enrollment supplies the age clock and lease expiry checks; this adapter joins metadata.
    """
    @_fixed
    def __init__(self,source:CurrentTrustedPeerRecord,*,expected:TrustedPeerRecord):
        r=_record(expected)
        _need(r.active is True)
        self._source=source
        self._pin=self._key(r)

    @staticmethod
    def _key(r):
        return (r.revision,r.principal_id.int,r.principal_generation,r.profile,
            binding_digest(r.peer),r.authentication_sha256)

    @_fixed
    def current(self,*,principal=None,profile=None,worker_sha256=None,lease_sha256=None,connection_id=None):
        # Each call reads current authority; no cached prior grant is returned.
        r=_record(self._source.read())
        _need(r.active is True and self._key(r)==self._pin)
        if connection_id is not None:
            _need(principal is None and profile is None and worker_sha256 is None and lease_sha256 is None)
            _need(_uuid(connection_id).int==r.peer.connection_id.int)
            return AuthenticatedPeerObservation(r.peer,r.authentication_sha256,r.observed_ns,r.expires_ns,True)
        pid,token=_plain(principal,PrincipalContext,('principal_id','token_digest'))
        _hash(token)  # Shape only; source must authenticate the application context upstream.
        _need(_uuid(pid).int==r.principal_id.int and type(profile) is str and profile==PROFILE
            and _hash(worker_sha256)==identity_digest(r.peer.identity)
            and _hash(lease_sha256)==r.peer.lease_sha256)
        return PrincipalAuthority(_uuid(r.principal_id),r.principal_generation,PROFILE,
            identity_digest(r.peer.identity),r.peer.lease_sha256,True)
