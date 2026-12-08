"""Actual fixed digest exchange in memory; no listener/scheduler/child process."""
from dataclasses import replace
from datetime import datetime, timezone
import hashlib
import json
import unittest
from uuid import UUID

from infra.scheduler import remote_integrity_worker as r
from packages.contracts.capabilities.manifest import CapabilityManifest, IntegrityParameters, FixtureLimits
from services.worker.hatchet_contracts import Binding, DispatchSpec


class Clock:
    def __init__(self):self.ns=1000
    def __call__(self):return self.ns


class Fixture:
    def __init__(self,artifact=b'benign supplied integrity fixture',expected=None):
        self.clock=Clock();self.artifact=artifact
        self.manifest=CapabilityManifest(IntegrityParameters(hashlib.sha256(artifact if expected is None else expected).hexdigest(),
            len(artifact if expected is None else expected)),FixtureLimits(65536,4096,1000,1,1048576))
        self.identity=r.WorkerIdentity(Binding(UUID(int=1),UUID(int=2),UUID(int=3),'fixed-integrity','e4'),
            UUID(int=4),UUID(int=5),1)
        self.pin=r.identity_digest(self.identity)
        self.spec=DispatchSpec(UUID(int=7),'fixed-dispatch',hashlib.sha256(artifact).hexdigest(),0,
            datetime(2026,12,8,tzinfo=timezone.utc))
        self.lease=r.AttemptLease(self.spec,UUID(int=6),1,2000000000,self.manifest.manifest_sha256)
        declaration=json.dumps({'schema_version':1,'manifest':self.manifest.metadata(),'supplied_bytes':len(artifact)},
            sort_keys=True,separators=(',',':')).encode('ascii')
        self.request=r.Request(UUID(int=8),self.pin,r.lease_digest(self.lease),declaration,artifact)
        self.worker=r.RemoteIntegrityWorker(self.identity,self.lease,expected_identity_sha256=self.pin,clock=self.clock)
    def channel(self):return r.BoundInMemoryChannel(self.worker,expected_identity_sha256=self.pin)
    def exchange(self,port=None,request=None,lease=None):
        return r.exchange_integrity(port or self.channel(),request or self.request,lease or self.lease,
            expected_identity_sha256=self.pin,clock=self.clock)


class ChangedPort:
    def __init__(self,f,mode):self.f=f;self.mode=mode;self.channel=f.channel();self.channel_id=self.channel.channel_id
    def peer_identity(self):
        if self.mode=='identity':return replace(self.f.identity,instance_id=UUID(int=999))
        return self.channel.peer_identity()
    def exchange(self,packet,deadline_ns):
        if self.mode=='lost_before':raise ConnectionError('private failure detail')
        result=self.channel.exchange(packet,deadline_ns)
        if self.mode=='lost_after':raise ConnectionError('private receipt loss')
        if self.mode=='interrupt':raise KeyboardInterrupt('private control')
        if self.mode=='cancel':self.f.worker.cancel(r.lease_digest(self.f.lease))
        if self.mode=='late':self.f.clock.ns+=1000000000
        if self.mode=='corrupt':return result+b' '
        return result
    def close(self):
        value=self.channel.close()
        if self.mode=='close_late':self.f.clock.ns+=1000000000
        if self.mode=='cleanup':return replace(value,closed=False)
        if self.mode=='stale':return replace(value,lease_sha256='f'*64)
        if self.mode=='rebound':
            self.channel_id=UUID(int=999);return replace(value,channel_id=self.channel_id)
        if self.mode=='malformed':return replace(value,worker_sha256=object())
        if self.mode=='clock':raise OSError('unavailable final observation')
        return value


class Tests(unittest.TestCase):
    def test_actual_exchange_digest_metadata_and_channel_teardown(self):
        f=Fixture();result=f.exchange()
        self.assertEqual(result.status,'verified');self.assertTrue(result.cleanup_resolved)
        self.assertEqual(result.delivery,'replied');self.assertEqual(f.worker.executions,1)
        receipt=json.loads(result.receipt)
        self.assertEqual(receipt['evaluation']['actual_sha256'],hashlib.sha256(f.artifact).hexdigest())
        self.assertEqual(receipt['evaluation']['resource_limits'],'not_evaluated')
        self.assertNotIn('benign supplied',result.receipt.decode())
        self.assertEqual(f.worker.active_channels,0)

    def test_empty_exact_limit_and_declared_mismatch(self):
        for artifact in (b'',b'x'*65536):
            f=Fixture(artifact);self.assertEqual(f.exchange().status,'verified');self.assertEqual(f.worker.active_channels,0)
        f=Fixture(b'actual',expected=b'different')
        result=f.exchange();self.assertEqual(json.loads(result.receipt)['evaluation']['integrity_verdict'],'mismatch')

    def test_wire_closed_framing_and_immutable_artifact_bound(self):
        f=Fixture();packet=r.encode_request(f.request)
        self.assertEqual(r.decode_request(packet),f.request)
        for value in (bytearray(packet),packet[:3],packet+b'x',b'\xff'*4+b'bad'):
            with self.assertRaises(r.RemoteIntegrityError):r.decode_request(value)
        result=f.exchange(request=replace(f.request,artifact=b'tampered'))
        self.assertIsNone(result.receipt);self.assertEqual(f.worker.executions,0);self.assertEqual(f.worker.active_channels,0)

    def test_independent_pin_and_current_instance_not_request_self_attestation(self):
        f=Fixture()
        with self.assertRaises(r.RemoteIntegrityError):r.BoundInMemoryChannel(f.worker,expected_identity_sha256='f'*64)
        result=f.exchange(ChangedPort(f,'identity'))
        self.assertIsNone(result.receipt);self.assertEqual(result.delivery,'not_sent');self.assertEqual(f.worker.active_channels,0)
        restarted=r.WorkerIdentity(f.identity.binding,f.identity.worker_id,UUID(int=99),2)
        self.assertNotEqual(r.identity_digest(restarted),f.pin)

    def test_duplicate_burns_once_even_different_request_id(self):
        f=Fixture();self.assertEqual(f.exchange().status,'verified')
        second=f.exchange(request=replace(f.request,request_id=UUID(int=42)))
        self.assertIsNone(second.receipt);self.assertEqual(f.worker.executions,1);self.assertEqual(f.worker.active_channels,0)

    def test_connection_loss_before_and_after_no_automatic_retry(self):
        for mode,count in (('lost_before',0),('lost_after',1)):
            f=Fixture();result=f.exchange(ChangedPort(f,mode))
            self.assertEqual(result.delivery,'uncertain');self.assertIsNone(result.receipt)
            self.assertTrue(result.cleanup_resolved);self.assertEqual(f.worker.executions,count)
            self.assertEqual(f.worker.active_channels,0)

    def test_cancel_before_and_after_evaluation_withholds_output(self):
        f=Fixture();f.worker.cancel(r.lease_digest(f.lease));self.assertIsNone(f.exchange().receipt)
        self.assertEqual(f.worker.executions,0);self.assertEqual(f.worker.active_channels,0)
        f=Fixture();result=f.exchange(ChangedPort(f,'cancel'))
        self.assertEqual(result.status,'canceled_or_expired');self.assertIsNone(result.receipt)
        self.assertEqual(f.worker.executions,1);self.assertEqual(f.worker.active_channels,0)

    def test_expiry_clock_and_local_deadline_no_success(self):
        f=Fixture();f.clock.ns=f.lease.expires_ns;self.assertIsNone(f.exchange().receipt)
        f=Fixture();result=f.exchange(ChangedPort(f,'late'));self.assertIsNone(result.receipt)
        self.assertTrue(result.cleanup_resolved);self.assertEqual(f.worker.active_channels,0)
        f=Fixture();result=f.exchange(ChangedPort(f,'close_late'))
        self.assertEqual(result.status,'deadline');self.assertIsNone(result.receipt)
        self.assertTrue(result.cleanup_resolved);self.assertEqual(f.worker.active_channels,0)

    def test_receipt_tamper_cleanup_unknown_and_stale_fence_withhold(self):
        for mode in ('corrupt','cleanup','stale','clock','rebound','malformed'):
            f=Fixture();result=f.exchange(ChangedPort(f,mode))
            self.assertIsNone(result.receipt);self.assertEqual(f.worker.active_channels,0)
            if mode in ('cleanup','clock','rebound','malformed'):self.assertFalse(result.cleanup_resolved)

    def test_explicit_second_generation_requires_prior_settlement_and_rejects_old(self):
        f=Fixture();self.assertEqual(f.exchange().status,'verified')
        next_lease=replace(f.lease,dispatch=replace(f.spec,generation=1),attempt_id=UUID(int=123),fence=2)
        with self.assertRaises(r.RemoteIntegrityError):f.worker.advance(next_lease,prior_settled=False)
        f.worker.advance(next_lease,prior_settled=True)
        self.assertIsNone(f.exchange().receipt)
        request=replace(f.request,lease_sha256=r.lease_digest(next_lease),request_id=UUID(int=124))
        self.assertEqual(f.exchange(request=request,lease=next_lease).status,'verified')
        self.assertEqual(f.worker.executions,2);self.assertEqual(f.worker.active_channels,0)
        with self.assertRaises(r.RemoteIntegrityError):f.worker.advance(next_lease,prior_settled=True)

    def test_interrupt_always_closes_own_channel(self):
        f=Fixture()
        with self.assertRaises(KeyboardInterrupt):f.exchange(ChangedPort(f,'interrupt'))
        self.assertEqual(f.worker.active_channels,0)

    def test_bounded_channels_input_and_no_implicit_recovery(self):
        f=Fixture();first=f.channel();second=f.channel()
        with self.assertRaises(r.RemoteIntegrityError):f.channel()
        first.close();second.close();self.assertEqual(f.worker.active_channels,0)
        f=Fixture();result=f.exchange(request=replace(f.request,artifact=b'x'*65537))
        self.assertEqual(result.delivery,'not_sent');self.assertEqual(f.worker.executions,0)
        self.assertEqual(f.worker.active_channels,0)


if __name__=='__main__':unittest.main()
