"""A matching note alone is never proof of a specific interrupted write."""
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock
from uuid import uuid4

from services.api import db
from services.api.errors import Problem
from services.api.workbench import routes


class ResearchReceipt(TestCase):
    def setUp(self):
        self.key = str(uuid4())
        self.links = SimpleNamespace(conn=Mock(), scope=dict(case=uuid4(), owner=uuid4()))
        self.note = dict(action="research_note", payload=dict(text="synthetic", start_byte=28, end_byte=40))
        self.original = routes.Work(expected_revision=3, generation=1, access_revision=uuid4(), **self.note)
        self.probe = self.original.model_copy(update=dict(action="research_receipt", payload=self.note))
        self.row = SimpleNamespace(request_hash=db.digest(self.original.model_dump(mode="json")), id=uuid4())
        self.lookup = self.links.conn.execute.return_value.one_or_none
        self.lookup.return_value = self.row
        self.prior = {str(self.row.id): dict(kind="research_note", generation=2, case_revision=3)}

    def test_read_only_keyed_receipt_and_absence(self):
        self.assertEqual(routes.research_receipt(self.links, self.key, self.probe, self.prior), str(self.row.id))
        statement, scope = self.links.conn.execute.call_args.args
        self.assertTrue(str(statement).startswith("SELECT "))
        self.assertEqual(scope, dict(self.links.scope, op=db.digest(["workbench", self.key])))
        self.lookup.return_value = None
        self.assertIsNone(routes.research_receipt(self.links, self.key, self.probe, self.prior))

    def test_different_request_or_mismatched_sealed_entry_refused(self):
        for change in (dict(expected_revision=4), dict(access_revision=uuid4()), dict(generation=2),
                       dict(payload=dict(self.note, payload=dict(self.note["payload"], end_byte=41)))):
            with self.subTest(change=change), self.assertRaises(Problem):
                routes.research_receipt(self.links, self.key, self.probe.model_copy(update=change), self.prior)
        for change in (dict(kind="research_delete"), dict(generation=3), dict(case_revision=2)):
            prior = {str(self.row.id): dict(self.prior[str(self.row.id)], **change)}
            with self.subTest(change=change), self.assertRaises(Problem):
                routes.research_receipt(self.links, self.key, self.probe, prior)
        with self.assertRaises(Problem):
            routes.research_receipt(self.links, self.key, self.probe, {})
        with self.assertRaises(ValueError):
            routes.research_receipt(self.links, self.key,
                self.probe.model_copy(update=dict(payload=dict(self.note, action="index"))), self.prior)
