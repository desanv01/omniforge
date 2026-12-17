"""Invented local identity/authority metadata only; no jobs or connections."""
from dataclasses import replace
import json
import unittest
from uuid import UUID

from infra.scheduler import remote_integrity_enrollment as e
from infra.scheduler.remote_integrity_framing import PeerBinding, binding_digest
from infra.scheduler.remote_integrity_worker import identity_digest, lease_digest
from services.api.streams import PrincipalContext
from test_remote_integrity_worker import Fixture


class Authority:
    def __init__(self,state):self.state=state;self.calls=0;self.hook=None
    def current(self,**kwargs):
        self.calls+=1
        if self.hook:self.hook()
        return self.state


class Observer:
    def __init__(self,state):self.state=state;self.calls=0;self.hook=None
    def current(self,**kwargs):
        self.calls+=1
        if self.hook:self.hook()
        return self.state


class Setup:
    def __init__(self):
        self.fixture=Fixture();f=self.fixture
        self.principal=PrincipalContext(UUID(int=40),'f'*64)
        self.peer=PeerBinding(UUID(int=55),f.identity,lease_digest(f.lease))
        self.authority=Authority(e.PrincipalAuthority(self.principal.principal_id,1,e.PROFILE,
            identity_digest(f.identity),lease_digest(f.lease),True))
        self.observer=Observer(e.AuthenticatedPeerObservation(self.peer,'e'*64,0,500000000,True))
        self.registry=e.IntegrityEnrollment(self.peer,f.lease,expected_binding_sha256=binding_digest(self.peer),
            expected_authentication_sha256='e'*64,authority=self.authority,peer_observer=self.observer,clock=f.clock)
    def request(self,n=1,generation=1):return e.EnrollmentRequest(UUID(int=n),generation)
    def enroll(self):return self.registry.enroll(self.principal,self.request())
    def project(self,p,generation=1):return self.registry.project(self.principal,p.enrollment.enrollment_id,principal_generation=generation)


class Tests(unittest.TestCase):
    def test_enroll_current_projection_and_detached_framing_binding(self):
        s=Setup();p=s.enroll();out=s.project(p)
        self.assertEqual(out.enrollment.profile,e.PROFILE)
        self.assertEqual(binding_digest(out.peer),binding_digest(s.peer))
        self.assertLessEqual(len(out.metadata),2048)
        self.assertEqual(json.loads(out.metadata)['status'],'current_observation')
        self.assertNotIn('f'*64,out.metadata.decode())
        object.__setattr__(out.peer.identity.binding,'namespace','mutated')
        object.__setattr__(out.enrollment,'principal_generation',99)
        fresh=s.project(p)
        self.assertEqual(fresh.enrollment.principal_generation,1)
        self.assertEqual(fresh.peer.identity.binding.namespace,'e4')
        self.assertEqual(s.fixture.worker.executions,0)
        self.assertEqual(s.fixture.worker.active_channels,0)

    def test_request_replay_after_success_or_failed_authority_is_refused(self):
        s=Setup();s.enroll()
        with self.assertRaises(e.EnrollmentRefused):s.enroll()
        s=Setup();s.authority.state=replace(s.authority.state,allowed=False)
        with self.assertRaises(e.EnrollmentRefused):s.enroll()
        s.authority.state=replace(s.authority.state,allowed=True)
        with self.assertRaises(e.EnrollmentRefused):s.enroll()
        self.assertIsNotNone(s.registry.enroll(s.principal,s.request(2)))

    def test_principal_profile_worker_lease_generation_and_grant_refusals(self):
        for key,value in (('principal_id',UUID(int=999)),('profile','other'),('worker_sha256','a'*64),
                          ('lease_sha256','b'*64),('generation',2),('generation',True),('allowed',False)):
            with self.subTest(key=key):
                s=Setup();s.authority.state=replace(s.authority.state,**{key:value})
                with self.assertRaises(e.EnrollmentRefused):s.enroll()

    def test_peer_binding_authentication_retirement_and_time_refusals(self):
        for mode in ('connection','worker','lease','auth','retired','future','expired','long','bool'):
            with self.subTest(mode=mode):
                s=Setup();o=s.observer.state
                if mode=='connection':o=replace(o,binding=replace(s.peer,connection_id=UUID(int=99)))
                if mode=='worker':o=replace(o,binding=replace(s.peer,identity=replace(s.peer.identity,epoch=2)))
                if mode=='lease':o=replace(o,binding=replace(s.peer,lease_sha256='a'*64))
                if mode=='auth':o=replace(o,authentication_sha256='a'*64)
                if mode=='retired':o=replace(o,current=False)
                if mode=='future':o=replace(o,observed_ns=1001)
                if mode=='expired':o=replace(o,expires_ns=1000)
                if mode=='long':o=replace(o,expires_ns=1000000001)
                if mode=='bool':o=replace(o,expires_ns=True)
                s.observer.state=o
                with self.assertRaises(e.EnrollmentRefused):s.enroll()

    def test_current_checks_revoke_projection_and_generation_cannot_roll_back(self):
        s=Setup();p=s.enroll()
        s.authority.state=replace(s.authority.state,generation=2)
        with self.assertRaises(e.EnrollmentRefused):s.project(p)
        s.authority.state=replace(s.authority.state,generation=1)
        with self.assertRaises(e.EnrollmentRefused):s.project(p)
        s=Setup();p=s.enroll();s.authority.state=replace(s.authority.state,allowed=False)
        with self.assertRaises(e.EnrollmentRefused):s.project(p)
        s=Setup();p=s.enroll();s.observer.state=replace(s.observer.state,current=False)
        with self.assertRaises(e.EnrollmentRefused):s.project(p)

    def test_retirement_sticky_old_and_new_requests_and_old_registry_refuse(self):
        s=Setup();p=s.enroll()
        retired=s.registry.retire(s.principal,p.enrollment.enrollment_id,s.request(2))
        self.assertEqual(json.loads(retired)['status'],'retired')
        with self.assertRaises(e.EnrollmentRefused):s.project(p)
        with self.assertRaises(e.EnrollmentRefused):s.registry.enroll(s.principal,s.request(3))
        with self.assertRaises(e.EnrollmentRefused):s.registry.retire(s.principal,p.enrollment.enrollment_id,s.request(2))
        other=Setup()
        with self.assertRaises(e.EnrollmentRefused):other.project(p)

    def test_new_authority_generation_can_retire_but_not_project_old_enrollment(self):
        s=Setup();p=s.enroll();s.authority.state=replace(s.authority.state,generation=2)
        with self.assertRaises(e.EnrollmentRefused):s.project(p,2)
        result=s.registry.retire(s.principal,p.enrollment.enrollment_id,s.request(2,2))
        self.assertEqual(json.loads(result)['status'],'retired')

    def test_callback_retirement_invalidates_outer_projection(self):
        s=Setup();p=s.enroll()
        def retire():
            s.observer.hook=None
            s.registry.retire(s.principal,p.enrollment.enrollment_id,s.request(2))
        s.observer.hook=retire
        with self.assertRaises(e.EnrollmentRefused):s.project(p)

    def test_expiry_and_clock_rollback_are_not_implicit_grants(self):
        s=Setup();p=s.enroll();s.fixture.clock.ns=500000000
        with self.assertRaises(e.EnrollmentRefused):s.project(p)
        s=Setup();p=s.enroll();s.fixture.clock.ns=0
        with self.assertRaises(e.EnrollmentRefused):s.project(p)

    def test_bounded_burned_requests_and_no_credential_or_job_issuance(self):
        s=Setup();s.authority.state=replace(s.authority.state,allowed=False)
        for n in range(1,e.MAX_REQUESTS+1):
            with self.assertRaises(e.EnrollmentRefused):s.registry.enroll(s.principal,s.request(n))
        calls=s.authority.calls
        with self.assertRaises(e.EnrollmentRefused):s.registry.enroll(s.principal,s.request(99))
        self.assertEqual(s.authority.calls,calls)
        self.assertEqual(s.fixture.worker.executions,0)
        self.assertEqual(s.fixture.worker.active_channels,0)

    def test_final_enrollment_release_refuses_shortened_observation_boundary(self):
        s=Setup()
        def shorten():
            if s.observer.calls==2:
                s.observer.state=replace(s.observer.state,expires_ns=2000)
        s.observer.hook=shorten
        ticks=iter((1000,1000,2000));s.registry._clock=lambda:next(ticks)
        with self.assertRaises(e.EnrollmentRefused):s.enroll()
        self.assertEqual(s.observer.calls,2)
        self.assertIsNone(s.registry._entry)
        with self.assertRaises(e.EnrollmentRefused):s.enroll()

    def test_final_projection_refuses_shortened_observation_boundary(self):
        s=Setup();p=s.enroll()
        self.assertGreater(p.enrollment.expires_ns,2000)
        def shorten():
            if s.observer.calls==4:
                s.observer.state=replace(s.observer.state,expires_ns=2000)
        s.observer.hook=shorten
        ticks=iter((1000,1000,2000));s.registry._clock=lambda:next(ticks)
        with self.assertRaises(e.EnrollmentRefused):s.project(p)
        self.assertEqual(s.observer.calls,4)

    def test_malformed_or_uninitialized_dependency_errors_are_fixed_context_free(self):
        for kind in ('authority','peer','exception'):
            s=Setup()
            if kind=='authority':s.authority.state=object.__new__(e.PrincipalAuthority)
            if kind=='peer':s.observer.state=object.__new__(e.AuthenticatedPeerObservation)
            if kind=='exception':
                def fail():raise ValueError('raw secret-like detail')
                s.authority.hook=fail
            with self.assertRaises(e.EnrollmentRefused) as caught:s.enroll()
            self.assertIsNone(caught.exception.__context__);self.assertIsNone(caught.exception.__cause__)
            self.assertNotIn('raw secret',str(caught.exception))

    def test_wrong_prequalification_pin_and_changed_second_observation_refuse(self):
        s=Setup()
        with self.assertRaises(e.EnrollmentRefused):e.IntegrityEnrollment(s.peer,s.fixture.lease,
            expected_binding_sha256='a'*64,expected_authentication_sha256='e'*64,
            authority=s.authority,peer_observer=s.observer,clock=s.fixture.clock)
        s=Setup()
        def second():
            if s.observer.calls==2:s.observer.state=replace(s.observer.state,authentication_sha256='a'*64)
        s.observer.hook=second
        with self.assertRaises(e.EnrollmentRefused):s.enroll()


if __name__=='__main__':unittest.main()
