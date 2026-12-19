"""Single-record synthetic app-owned SQLite source; no credential or transport API."""
from dataclasses import replace
from functools import wraps
import json
import sqlite3
from uuid import UUID

from infra.scheduler.remote_integrity_observer import TrustedPeerRecord, TrustedEnrollmentObserver
from infra.scheduler.remote_integrity_worker import WorkerIdentity
from infra.scheduler.remote_integrity_framing import PeerBinding
from services.worker.hatchet_contracts import Binding

MAX_BYTES=4096
_DDL='CREATE TABLE integrity_peer (slot INTEGER PRIMARY KEY CHECK(slot=1), body BLOB NOT NULL CHECK(length(body)<=4096))'


class RegistryRefused(ValueError):
    def __init__(self):super().__init__('Trusted peer registry unavailable.')


def _need(ok):
    if ok is not True:raise RegistryRefused()


def _fixed(fn):
    @wraps(fn)
    def call(*a,**kw):
        failed=False
        try:result=fn(*a,**kw)
        except Exception:failed=True
        if failed:raise RegistryRefused()
        return result
    return call


class _Supplied:
    def __init__(self,value):self.value=value
    def read(self):return self.value


def _admit(r):
    _need(type(r) is TrustedPeerRecord)
    names=('revision','principal_id','principal_generation','profile','peer',
           'authentication_sha256','observed_ns','expires_ns','active')
    captured=TrustedPeerRecord(*(object.__getattribute__(r,k) for k in names))
    _need(type(captured.active) is bool)
    positive=replace(captured,active=True)
    port=TrustedEnrollmentObserver(_Supplied(positive),expected=positive)
    observation=port.current(connection_id=positive.peer.connection_id)
    return replace(captured,principal_id=UUID(int=captured.principal_id.int),peer=observation.binding)


def _encode(r):
    r=_admit(r);p=r.peer;i=p.identity;b=i.binding
    values=[1,r.revision,str(r.principal_id),r.principal_generation,r.profile,
        str(p.connection_id),str(b.tenant_id),str(b.workflow_id),str(b.workflow_version_id),
        b.workflow_name,b.namespace,str(i.worker_id),str(i.instance_id),i.epoch,
        p.lease_sha256,r.authentication_sha256,r.observed_ns,r.expires_ns,r.active]
    body=json.dumps(values,ensure_ascii=True,separators=(',',':')).encode('ascii')
    _need(len(body)<=MAX_BYTES)
    return body


def _decode(body):
    _need(type(body) is bytes and 1<=len(body)<=MAX_BYTES)
    v=json.loads(body)
    _need(type(v) is list and len(v)==19 and type(v[0]) is int and v[0]==1)
    for n in (2,5,6,7,8,11,12):
        _need(type(v[n]) is str and len(v[n])==36)
        _need(str(UUID(v[n]))==v[n])
    p=PeerBinding(UUID(v[5]),WorkerIdentity(Binding(UUID(v[6]),UUID(v[7]),UUID(v[8]),v[9],v[10]),
        UUID(v[11]),UUID(v[12]),v[13]),v[14])
    r=_admit(TrustedPeerRecord(v[1],UUID(v[2]),v[3],v[4],p,v[15],v[16],v[17],v[18]))
    _need(_encode(r)==body)
    return r


class SQLiteTrustedPeerRegistry:
    """Caller supplies an exclusive, isolated SQLite connection with busy timeout <=1s.

    initialize=True creates only in an empty private database. Never resets a head.
    Caller owns connection close. Unconfirmed transaction failure latches this instance.
    """
    @_fixed
    def __init__(self,connection,*,initialize=False):
        _need(type(connection) is sqlite3.Connection and type(initialize) is bool)
        self._db=connection;self._failed=False
        _need(not connection.in_transaction)
        _need(0<=connection.execute('PRAGMA busy_timeout').fetchone()[0]<=1000)
        def setup():
            tables=connection.execute("SELECT name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'").fetchmany(3)
            if initialize:
                _need(tables==[])
                connection.execute(_DDL)
            else:_need(tables==[('integrity_peer',_DDL)])
        self._transaction(setup)

    def _transaction(self,action):
        _need(not self._failed and not self._db.in_transaction)
        try:
            self._db.execute('BEGIN IMMEDIATE')
            result=action()
            self._db.commit()
            _need(not self._db.in_transaction)
            return result
        except BaseException:
            self._failed=True
            try:self._db.rollback()
            except BaseException:pass
            raise

    def _head(self):
        rows=self._db.execute('SELECT slot,body FROM integrity_peer LIMIT 2').fetchall()
        _need(len(rows)==1 and rows[0][0]==1)
        return _decode(rows[0][1])

    @_fixed
    def read(self):
        return self._transaction(self._head)

    @_fixed
    def replace(self,record,*,expected_revision):
        # Detached admission completes before acquiring database resources.
        body=_encode(record);candidate=_decode(body)
        _need(type(expected_revision) is int and 0<=expected_revision<2**63-1)
        _need(candidate.revision==expected_revision+1)
        def change():
            count=self._db.execute('SELECT count(*) FROM integrity_peer').fetchone()[0]
            if expected_revision==0:
                _need(count==0 and candidate.active is True)
                self._db.execute('INSERT INTO integrity_peer(slot,body) VALUES(1,?)',(body,))
            else:
                old=self._head()
                _need(old.revision==expected_revision and old.active is True
                    and candidate.principal_id==old.principal_id
                    and candidate.principal_generation>=old.principal_generation)
                changed=self._db.execute('UPDATE integrity_peer SET body=? WHERE slot=1 AND body=?',
                    (body,_encode(old))).rowcount
                _need(changed==1)
            return candidate
        return self._transaction(change)
