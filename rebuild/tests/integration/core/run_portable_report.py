"""Prepared only: Main must inject a dedicated migrated PostgreSQL engine.

No engine/config discovery, standalone invocation or database action on import.
Reuse the accepted timeline fixture's synthetic admission and preservation checks.
"""
import hashlib
import json
import unittest
from unittest.mock import patch
from uuid import uuid4

from sqlalchemy import text

from services.api.runs import report_capability
from services.api.runs.report_capability import AuthorizedEvidenceSelection, RunReportCapabilityError
from services.api.runs.timeline_storage import bind_run_portable_report_storage
from services.api.streams import PrincipalContext
from tests.integration.core import run_timeline_storage as timeline_fixture
from tests.integration.core.worker_authority import snapshot


class PortableRunReportCoreProof(unittest.TestCase):
    engine = None
    setUp = timeline_fixture.RunTimelineStorageCoreProof.setUp
    preserve_originals = timeline_fixture.RunTimelineStorageCoreProof.preserve_originals

    def denied(self, callback):
        with self.assertRaises(RunReportCapabilityError) as caught: callback()
        self.assertEqual(caught.exception.code, "forbidden")
        self.assertIsNone(caught.exception.__context__)
        self.assertIsNone(caught.exception.__cause__)
        self.assertNotIn(timeline_fixture.PAYLOAD_SENTINEL, str(caught.exception))

    def test_01_stored_metadata_resumes_without_write_or_payload(self):
        seen = []
        def evidence_port(context, run, refs):
            self.assertEqual(context, self.context)
            self.assertEqual(run, self.run)
            seen.append(refs)
            return AuthorizedEvidenceSelection(run, refs, ())
        with self.engine.connect() as conn:
            before = snapshot(conn)
            export = bind_run_portable_report_storage(conn, self.context, self.run, read_evidence=evidence_port)
            requested = uuid4()
            first_raw = export(limit=2, location_ids=(requested,))
            first = json.loads(first_raw)
            timeline = first["windows"][0]["timeline"]
            self.assertEqual([row["sequence"] for row in timeline["entries"]], [1, 2])
            self.assertEqual((timeline["next_after"], timeline["has_more"], timeline["partial"]), (2, True, True))
            self.assertEqual(first["evidence"][0]["status"], "missing")
            next_raw = export(after_sequence=timeline["next_after"], limit=2)
            resumed = json.loads(next_raw)["windows"][0]["timeline"]
            self.assertEqual([row["sequence"] for row in resumed["entries"]], [3])
            self.assertFalse(resumed["has_more"])
            self.assertTrue(resumed["partial"])
            for raw in (first_raw, next_raw):
                self.assertNotIn(timeline_fixture.PAYLOAD_SENTINEL.encode(), raw)
                self.assertNotIn(b'"payload"', raw)
                self.assertEqual(json.loads(raw)["claim_verification"], "not_performed")
            self.assertEqual(seen, [(requested,), ()])
            self.assertEqual(snapshot(conn), before)
            self.assertFalse(conn.closed)

    def test_02_foreign_missing_and_rotated_tokens_deny(self):
        with self.engine.connect() as conn:
            for context, run in ((self.context, self.foreign_run), (self.foreign_context, self.run),
                                  (self.context, uuid4()),
                                  (PrincipalContext(self.principal, hashlib.sha256(b"wrong-token").hexdigest()), self.run)):
                self.denied(lambda context=context, run=run:
                            bind_run_portable_report_storage(conn, context, run)())
            self.assertFalse(conn.closed)

    def test_03_grant_revoked_after_composition_before_output(self):
        fired = False
        original = report_capability.compose_portable_report
        def revoke(*args, **kwargs):
            nonlocal fired
            report = original(*args, **kwargs)
            with self.engine.begin() as other:
                self.assertEqual(other.execute(text("DELETE FROM case_grants WHERE principal_id=:p AND case_id=:c"),
                    {"p": self.principal, "c": self.case}).rowcount, 1)
            fired = True
            return report
        with self.engine.connect() as conn:
            before = snapshot(conn)
            try:
                with patch.object(report_capability, "compose_portable_report", side_effect=revoke):
                    self.denied(bind_run_portable_report_storage(conn, self.context, self.run))
                self.assertTrue(fired)
            finally:
                if fired:
                    with self.engine.begin() as other:
                        other.execute(text("INSERT INTO case_grants(principal_id,case_id,can_write) VALUES(:p,:c,false) ON CONFLICT DO NOTHING"),
                                      {"p": self.principal, "c": self.case})
            self.assertEqual(snapshot(conn), before)
            self.assertFalse(conn.closed)
