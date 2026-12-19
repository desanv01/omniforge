"""Offline validation of migration admission, investigation policy and inert history."""
import copy
from datetime import datetime, timezone
import unittest
from uuid import uuid4

from infra.core import migrate
from services.api import db
from services.api.runs import ai_journal as journal


def fixture(case):
    thread = str(uuid4())
    now = datetime.now(timezone.utc).isoformat()
    passage = {"association_id": str(uuid4()), "revision": 3, "start": 4, "end": 9, "alias": "E1",
               "sha256": "f" * 64, "passage_sha256": "e" * 64}
    op = dict(id=str(uuid4()), thread_id=thread, parent_id=None, branch=False, promoted=False,
              role="investigator", question="What happened?", status="completed", reason=None,
              pins=dict(passages=[passage], case_revision=2), created_at=now,
              usage=dict(input_tokens=30, output_tokens=20, cached_tokens=0), cost_micros=21,
              result=dict(outcome="answered", summary="An event occurred.", gaps=[],
                          claims=[dict(text="Event", supporting=["E1"], contradicting=[], uncertainty="Limited.")]),
              review=dict(decision="comment", text="Check evidence."))
    return dict(version=1, case_id=str(case), threads=[
        dict(id=thread, title="Offline question", archived=False, created_at=now, updated_at=now, items=[op])])


class JournalTests(unittest.TestCase):
    def test_reject_nonportable_history_before_saving(self):
        import json
        from services.api.ai_disclosure import checked_result, clean, portable_text
        from services.api.errors import Problem
        with self.assertRaises(Problem):
            clean("reference WINCRED:OmniForge:fixture")
        for value in ("Password rotation audit", "wincred:omniforge:sample", "/private/fixture"):
            with self.assertRaises(Problem):
                portable_text(value)
            with self.assertRaises(ValueError):
                checked_result(json.dumps(dict(summary=value, claims=[], outcome="answered", gaps=[])), [])

    def test_forward_only_opt_in(self):
        self.assertEqual(db.expected_schema(), "0009_provider_diagnostics")
        self.assertEqual(migrate.DEFAULT, "0009_provider_diagnostics")
        self.assertEqual(db.expected_schema(migrate.GROUP2), db.GROUP2_MIGRATION)
        writes = []
        migrate.upgrade(migrate.GROUP2, read_current=lambda: migrate.GROUP1, apply=writes.append)
        with self.assertRaises(RuntimeError):
            migrate.upgrade(migrate.GROUP1, read_current=lambda: migrate.GROUP2, apply=writes.append)
        with self.assertRaises(ValueError):
            migrate.upgrade("head", read_current=lambda: migrate.GROUP1, apply=writes.append)
        self.assertEqual(writes, [migrate.GROUP2])

    def test_all_five_run_bounds(self):
        limits = (4, 48_000, 6_000, 50_000, 240)
        journal._run_limits(*limits)
        for index in range(len(limits)):
            over = list(limits)
            over[index] += 1
            with self.subTest(index=index), self.assertRaisesRegex(journal.JournalError, "budget"):
                journal._run_limits(*over)

    def test_session_scope_and_preflight_before_database(self):
        user = uuid4()
        with self.assertRaises(journal.JournalError):
            journal.Journal(None, user, "session", lambda c: True)
        j = journal.Journal(None, user, "1" * 64, lambda c: True)
        base = dict(scope="standalone", case_id=None, question="Demo", role="chat",
                    body=b"test", pins=dict(estimated_input=2, max_tokens=5), reserve_micros=3)
        for change in [dict(case_id=user), dict(scope="case"), dict(scope="diagnostic"),
                       dict(pins=dict(estimated_input=2, max_tokens=5, passages=[{}])),
                       dict(pins=dict(estimated_input=True, max_tokens=5)), dict(body=b""),
                       dict(reserve_micros=50001), dict(reserve_micros=False)]:
            with self.subTest(change=change), self.assertRaises(journal.JournalError):
                j.preview(**(base | change))

    def test_inert_branch_detached(self):
        case = uuid4()
        data = fixture(case)
        branch = fixture(case)["threads"][0]
        data["threads"].append(branch)
        branch["items"][0].update(branch=True, promoted=True, parent_id=data["threads"][0]["items"][0]["id"])
        admitted = journal.validate_history(data, case)
        self.assertEqual(admitted, data)
        branch["items"][0]["pins"]["passages"].clear()
        self.assertNotEqual(admitted, data)

    def test_history_rejects_context_capabilities_and_invalid_provenance(self):
        case = uuid4()
        data = fixture(case)
        for change in [dict(status="running"), dict(role="diagnostic"), dict(body="hidden"),
                       dict(is_approved=True), dict(parent_id=str(uuid4())), dict(promoted=True),
                       dict(thread_id=str(uuid4())), dict(usage={"input_tokens": True}),
                       dict(cost_micros=-1), dict(review=dict(decision="verified", text="untrusted")),
                       dict(pins=dict(case_revision=1, passages=[], session="identity")),
                       dict(result=dict(outcome="answered", claims=[], gaps=[], summary="No citation."))]:
            forged = copy.deepcopy(data)
            forged["threads"][0]["items"][0].update(change)
            with self.subTest(change=change), self.assertRaisesRegex(journal.JournalError, "invalid_history"):
                journal.validate_history(forged, case)
        with self.assertRaises(journal.JournalError):
            journal.validate_history(data, uuid4())
        item = data["threads"][0]["items"][0]
        item["parent_id"] = item["id"]
        with self.assertRaises(journal.JournalError):
            journal.validate_history(data, case)

    def test_closed_usage_measurements(self):
        journal._usage(None)
        journal._usage(dict(input_tokens=None, cached_tokens=None, output_tokens=0))
        for corrupt in [dict(input_tokens=4, cached_tokens=5, output_tokens=1),
                        dict(input_tokens=4, output_tokens=True, cached_tokens=0),
                        dict(input_tokens=4, output_tokens=1, cached_tokens=0, payload="private")]:
            with self.assertRaises(journal.JournalError):
                journal._usage(corrupt)

    def test_history_limits_and_alias_equivalence(self):
        case = uuid4()
        for change in ({"start": 10}, {"end": 5000}, {"revision": 2**31}, {"alias": "E7"},
                       {"passage_sha256": "0" * 63}, {"text": "unexpected source"}):
            data = fixture(case)
            data["threads"][0]["items"][0]["pins"]["passages"][0].update(change)
            with self.subTest(change=change), self.assertRaises(journal.JournalError):
                journal.validate_history(data, case)

    def test_closed_history_does_not_import_approval_or_authority(self):
        case = uuid4()
        for mutation in (dict(approved=True), dict(owner="Impostor"), dict(version=True)):
            data = fixture(case) | mutation
            with self.assertRaises(journal.JournalError):
                journal.validate_history(data, case)
