"""Invented trusted metadata only; no socket, credential or worker execution."""
from dataclasses import replace
import unittest
from uuid import UUID
from infra.scheduler import remote_integrity_observer as o
from infra.scheduler import remote_integrity_enrollment as e
from infra.scheduler.remote_integrity_framing import binding_digest
from test_remote_integrity_enrollment import Setup


class Source:
    def __init__(self,value):self.value=value;self.calls=0
    def read(self):self.calls+=1;return self.value


class Tests(unittest.TestCase):
    def setup_record(self):
        s=Setup()
        r=o.TrustedPeerRecord(1,s.principal.principal_id,1,e.PROFILE,s.peer,'e'*64,0,500000000,True)
        source=Source(r);adapter=o.TrustedEnrollmentObserver(source,expected=r)
        s.registry=e.IntegrityEnrollment(s.peer,s.fixture.lease,
            expected_binding_sha256=binding_digest(s.peer),expected_authentication_sha256='e'*64,
            authority=adapter,peer_observer=adapter,clock=s.fixture.clock)
        return s,r,source,adapter

    def test_real_enrollment_join_and_detached_output(self):
        s,r,source,a=self.setup_record();p=s.enroll();s.project(p)
        self.assertEqual(source.calls,8)
        observation=a.current(connection_id=s.peer.connection_id)
        object.__setattr__(observation.binding.identity.binding,'namespace','changed')
        self.assertEqual(a.current(connection_id=s.peer.connection_id).binding.identity.binding.namespace,'e4')
        self.assertEqual(s.fixture.worker.executions,0)

    def test_revocation_and_each_identity_replacement_refuse(self):
        for delta in ({'active':False},{'revision':2},{'principal_generation':2},
            {'principal_id':UUID(int=90)},{'authentication_sha256':'a'*64},
            {'peer':None}):
            with self.subTest(delta=delta):
                s,r,source,a=self.setup_record();p=s.enroll();source.value=replace(r,**delta)
                with self.assertRaises(e.EnrollmentRefused):s.project(p)

    def test_foreign_connection_and_mixed_port_arguments_refuse(self):
        s,r,source,a=self.setup_record()
        with self.assertRaises(o.ObserverRefused):a.current(connection_id=UUID(int=99))
        with self.assertRaises(o.ObserverRefused):a.current(connection_id=s.peer.connection_id,principal=s.principal)
        with self.assertRaises(o.ObserverRefused):a.current(principal=s.principal,profile=e.PROFILE,
            worker_sha256='a'*64,lease_sha256=s.peer.lease_sha256)

    def test_shortened_window_is_preserved_and_expired_window_refused_by_enrollment(self):
        s,r,source,a=self.setup_record();p=s.enroll()
        source.value=replace(r,expires_ns=1001)
        self.assertEqual(s.project(p).enrollment.expires_ns,1001)
        s.fixture.clock.ns=1001
        with self.assertRaises(e.EnrollmentRefused):s.project(p)

    def test_replacement_between_authority_and_peer_read_refuses(self):
        s,r,source,a=self.setup_record()
        def read():
            source.calls+=1
            return r if source.calls==1 else replace(r,revision=2)
        source.read=read
        with self.assertRaises(e.EnrollmentRefused):s.enroll()
        self.assertEqual(source.calls,2)

    def test_malformed_source_and_exception_are_fixed_context_free(self):
        for mode in ('missing','bad','exception'):
            s,r,source,a=self.setup_record()
            if mode=='missing':source.value=object.__new__(o.TrustedPeerRecord)
            if mode=='bad':source.value=replace(r,revision=True)
            if mode=='exception':
                def read():raise ValueError('private provider detail')
                source.read=read
            with self.assertRaises(o.ObserverRefused) as caught:a.current(connection_id=s.peer.connection_id)
            self.assertIsNone(caught.exception.__context__)
            self.assertIsNone(caught.exception.__cause__)
            self.assertNotIn('private',str(caught.exception))


if __name__=='__main__':unittest.main()
