"""Trusted synthetic callbacks only; no journal repository, service or live reads."""
import asyncio
from datetime import datetime, timedelta, timezone, tzinfo
from dataclasses import FrozenInstanceError
import json
import traceback
import unittest
from unittest.mock import patch
from uuid import UUID
from itertools import islice

from services.api.runs.contracts import RunEvent, RunEventPage
from services.api.runs.timeline import bind_run_timeline, RunTimelineCapabilityError
from services.api.runs import timeline as adapter


RUN = UUID(int=11)
OTHER = UUID(int=12)
NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)


def event(sequence=1, kind="queued", **changes):
    fields = dict(run_id=RUN, sequence=sequence, type=kind, attempt_id=None,
                  occurred_at=NOW, payload={"private": "PRIVATE_PAYLOAD"})
    fields.update(changes)
    return RunEvent(**fields)


def page(items=None, **changes):
    if items is None:
        items = [event()]
    value = RunEventPage(run_id=RUN, items=items,
                         next_after=items[-1].sequence if items else 0, has_more=False)
    return value.model_copy(update=changes)


class TimelineCapabilityProof(unittest.TestCase):
    def refusal(self, code, callback):
        with self.assertRaises(RunTimelineCapabilityError) as caught:
            callback()
        error = caught.exception
        self.assertEqual(error.code, code)
        self.assertIsNone(error.__cause__)
        self.assertIsNone(error.__context__)
        self.assertNotIn("PRIVATE", str(error)+repr(error)+json.dumps(error.__dict__)+
                         "".join(traceback.format_exception(error)))

    def test_01_fixed_run_read_bounds_and_two_positive_authority_checks(self):
        order = []
        def authorize(): order.append("authorize"); return True
        def read(run_id, after, limit):
            order.append((run_id, after, limit))
            return page([event(5, "succeeded"), event(6, "cleanup_unresolved")], has_more=True)
        capability = bind_run_timeline(RUN, current_authority=authorize, read_page=read)
        result = capability(after_sequence=4, limit=2)
        self.assertEqual(order, ["authorize", (RUN,4,2), "authorize"])
        self.assertEqual((result.run_id,result.after_sequence,result.next_after),(str(RUN),4,6))
        self.assertTrue(result.has_more and result.partial)
        self.assertTrue(result.entries[0].terminal_looking_label)
        self.assertTrue(result.entries[1].cleanup_label)
        self.assertEqual(result.entries[1].event_type,"cleanup_unresolved")
        self.assertEqual(result.authority,"supplied_metadata_only")
        with self.assertRaises(FrozenInstanceError): result.partial = False

    def test_02_revoked_after_read_discards_result_and_early_denial_never_reads(self):
        for denied in (False, None, 1, "true"):
            reads=[]
            capability=bind_run_timeline(RUN,current_authority=lambda:denied,
                read_page=lambda *a:reads.append(a))
            self.refusal("forbidden",capability)
            self.assertEqual(reads,[])
        checks=iter((True,False));reads=[]
        def read(*args): reads.append(args);return page()
        capability=bind_run_timeline(RUN,current_authority=lambda:next(checks),read_page=read)
        self.refusal("forbidden",capability)
        self.assertEqual(len(reads),1)

    def test_03_payload_never_accessed_or_part_of_identity(self):
        class Unreadable:
            def __iter__(self): raise AssertionError("PRIVATE payload read")
            def __repr__(self): raise AssertionError("PRIVATE payload repr")
        original=event()
        supplied=page([original])
        capability=bind_run_timeline(RUN,current_authority=lambda:True,read_page=lambda *a:supplied)
        first=capability()
        supplied.items[0]=original.model_copy(update={"payload":Unreadable()})
        second=capability()
        self.assertEqual(first.identity,second.identity)
        self.assertNotIn("PRIVATE",second.canonical_json())
        self.assertNotIn("payload",second.canonical_json())

    def test_04_foreign_page_event_and_malformed_metadata_refuse(self):
        bad_pages=[page(run_id=OTHER),page([event(run_id=OTHER)]),
                   page(schema_version=True),page(next_after=True),page(has_more=1),
                   page(next_after=2),page().model_copy(update={"items":()}),RunEventPage.model_construct(run_id=RUN),
                   page([event().model_copy(update={"sequence":True})]),
                   page([event().model_copy(update={"type":"PRIVATE_TYPE"})]),
                   page([event().model_copy(update={"occurred_at":NOW.replace(tzinfo=None)})]),
                   {"run_id":"PRIVATE_FOREIGN"}]
        for supplied in bad_pages:
            capability=bind_run_timeline(RUN,current_authority=lambda:True,read_page=lambda *a:supplied)
            self.refusal("invalid_page",capability)

    def test_05_cursor_order_limit_and_has_more_consistency(self):
        cases=[(page([event(),event()]),0,2), (page([event(2),event()]),0,2),
               (page([event(),event(3)]),0,2), (page(),1,1), (page(has_more=True),0,2),
               (page([],has_more=True),0,1), (page([event(),event(2)]),0,1),
               (page([],next_after=0),5,2),
               (page([event(2**63-1)],has_more=True),2**63-2,1)]
        for supplied, after, limit in cases:
            capability=bind_run_timeline(RUN,current_authority=lambda:True,read_page=lambda *a:supplied)
            self.refusal("invalid_page",lambda:capability(after_sequence=after,limit=limit))

    def test_06_empty_and_end_boundaries_preserve_partiality_without_completeness_claim(self):
        for after,partial in ((0,False),(2**63-1,True)):
            supplied=page([],next_after=after)
            capability=bind_run_timeline(RUN,current_authority=lambda:True,read_page=lambda *a:supplied)
            result=capability(after_sequence=after,limit=100)
            self.assertEqual(result.next_after,after)
            self.assertEqual(result.partial,partial)
            self.assertEqual(result.entries,())
            self.assertEqual(result.authority,"supplied_metadata_only")
        supplied=page([event(2**63-1,"failed")])
        result=bind_run_timeline(RUN,current_authority=lambda:True,read_page=lambda *a:supplied)(
            after_sequence=2**63-2,limit=1)
        self.assertTrue(result.partial)

    def test_07_invalid_window_refuses_before_callbacks(self):
        calls=[]
        capability=bind_run_timeline(RUN,current_authority=lambda:calls.append(1),read_page=lambda *a:calls.append(2))
        for key,values in (("after_sequence",(True,-1,2**63,1.0,"PRIVATE_CURSOR")),
                           ("limit",(True,0,101,1.0,"PRIVATE_LIMIT"))):
            for value in values:
                self.refusal("invalid_window",lambda key=key,value=value:capability(**{key:value}))
        self.assertEqual(calls,[])

    def test_08_binding_rejects_untrusted_identity_or_callback_and_snapshots_uuid(self):
        malformed=object.__new__(UUID);object.__setattr__(malformed,"int",True)
        for value in (None,str(RUN),UUID(int=0),malformed):
            self.refusal("invalid_context",lambda value=value:bind_run_timeline(
                value,current_authority=lambda:True,read_page=lambda *a:page()))
        self.refusal("invalid_context",lambda:bind_run_timeline(RUN,current_authority=True,read_page=None))
        mutable=UUID(int=RUN.int);seen=[]
        def read(run_id,*a): seen.append(run_id);return page()
        capability=bind_run_timeline(mutable,current_authority=lambda:True,read_page=read)
        object.__setattr__(mutable,"int",OTHER.int)
        self.assertEqual(capability().run_id,str(RUN))
        self.assertEqual(seen,[RUN])

    def test_09_callback_errors_sanitized_and_control_cancellation_preserved(self):
        def fail(*a): raise RuntimeError("PRIVATE_CALLBACK")
        self.refusal("forbidden",bind_run_timeline(RUN,current_authority=fail,read_page=fail))
        self.refusal("reader_failed",bind_run_timeline(RUN,current_authority=lambda:True,read_page=fail))
        def cancel(*a): raise asyncio.CancelledError()
        with self.assertRaises(asyncio.CancelledError):
            bind_run_timeline(RUN,current_authority=lambda:True,read_page=cancel)()

    def test_10_shared_list_growth_is_captured_through_bounded_islice(self):
        supplied=page()
        consumed=[];bounds=[]
        def growing_slice(items,stop):
            bounds.append(stop)
            items.extend(event(i) for i in range(2,202))
            def observe():
                for item in islice(items,stop):
                    consumed.append(1)
                    yield item
            return observe()
        capability=bind_run_timeline(RUN,current_authority=lambda:True,read_page=lambda *a:supplied)
        with patch.object(adapter,'islice',growing_slice):
            self.refusal('invalid_page',lambda:capability(limit=1))
        self.assertEqual(bounds,[2])
        self.assertEqual(len(consumed),2)

    def test_11_timezone_side_effect_cannot_change_captured_rows_page_or_uuid(self):
        second=event(2,'cleanup_received',attempt_id=UUID(int=77))
        first=event(1,'running')
        supplied=page([first,second])
        original_attempt=second.attempt_id
        class MutatingTimezone(tzinfo):
            calls=0
            def utcoffset(inner,value):
                inner.calls+=1
                first.sequence=90;first.type='failed'
                second.sequence=91;second.type='failed';second.run_id=OTHER
                object.__setattr__(original_attempt,'int',OTHER.int)
                supplied.next_after=999;supplied.has_more=True;supplied.run_id=OTHER
                supplied.items.extend(event(i) for i in range(3,203))
                return timedelta(0)
        changing=MutatingTimezone()
        first.occurred_at=NOW.replace(tzinfo=changing)
        capability=bind_run_timeline(RUN,current_authority=lambda:True,read_page=lambda *a:supplied)
        result=capability(limit=2)
        self.assertEqual(tuple(x.sequence for x in result.entries),(1,2))
        self.assertEqual(tuple(x.event_type for x in result.entries),('running','cleanup_received'))
        self.assertEqual(result.entries[1].attempt_id,str(UUID(int=77)))
        self.assertEqual((result.run_id,result.next_after,result.has_more),(str(RUN),2,False))
        self.assertEqual(changing.calls,1)

    def test_12_missing_metadata_keys_are_not_synthesized_by_detachment(self):
        for key in ('run_id','schema_version','sequence','type','attempt_id','occurred_at'):
            malformed=event()
            del malformed.__dict__[key]
            supplied=page().model_copy(update={'items':[malformed]})
            capability=bind_run_timeline(RUN,current_authority=lambda:True,read_page=lambda *a:supplied)
            self.refusal('invalid_page',capability)


if __name__ == "__main__":
    unittest.main()
