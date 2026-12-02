"""Shared SQL storage composition over fake connections; no database access."""
from itertools import repeat
import json
import unittest
from unittest.mock import patch
from uuid import UUID

from services.api.runs import report_capability
from services.api.runs.timeline_storage import (
    AUTHORITY_SQL, PAGE_SQL, RunTimelineStorageError, bind_run_portable_report_storage, bind_run_timeline_storage,
)
from services.api.runs.report_capability import AuthorizedEvidenceSelection, RunReportCapabilityError
from services.api.streams import PrincipalContext
from tests.contracts.investigation.test_run_timeline_storage import (
    Connection, PRINCIPAL, RUN, TOKEN, OTHER, empty, row,
)


class PortableStorageProof(unittest.TestCase):
    def connection(self, rows=None):
        result = Connection(rows)
        result.authorities = repeat(PRINCIPAL)
        return result

    def bind(self, connection, **kwargs):
        return bind_run_portable_report_storage(connection, PrincipalContext(PRINCIPAL, TOKEN), RUN, **kwargs)

    def refuse(self, code, callback):
        with self.assertRaises(RunReportCapabilityError) as caught: callback()
        self.assertEqual(caught.exception.code, code)
        self.assertIsNone(caught.exception.__context__)
        self.assertIsNone(caught.exception.__cause__)
        self.assertNotIn("PRIVATE", str(caught.exception))

    def test_shared_metadata_sql_partial_and_resumable_window(self):
        connection = self.connection([row(1, 4), row(2, 4, type="succeeded"), row(3, 4, type="cleanup_unresolved")])
        result = json.loads(self.bind(connection)(limit=2))
        timeline = result["windows"][0]["timeline"]
        self.assertEqual([item["sequence"] for item in timeline["entries"]], [1, 2])
        self.assertTrue(timeline["partial"] and timeline["has_more"])
        self.assertEqual(timeline["next_after"], 2)
        self.assertEqual(result["cleanup"], "not_inferred_from_labels_or_absence")
        self.assertEqual(sum(query == PAGE_SQL for query, _ in connection.calls), 1)
        self.assertTrue(all(query in (AUTHORITY_SQL, PAGE_SQL) for query, _ in connection.calls))
        self.assertTrue(all(parameters["principal"] == PRINCIPAL and parameters["token"] == TOKEN
                            and parameters["run"] == RUN for _, parameters in connection.calls))
        self.assertTrue(all(result.closed == 1 for result in connection.results))
        self.assertNotIn("payload", PAGE_SQL.lower())
        resumed = self.connection([row(3, 4, type="cleanup_unresolved")])
        page = json.loads(self.bind(resumed)(after_sequence=2, limit=2))["windows"][0]["timeline"]
        self.assertEqual((page["after_sequence"], page["next_after"], page["has_more"], page["partial"]),
                         (2, 3, False, True))

    def test_same_principal_evidence_port_explicit_and_omissions_missing(self):
        seen = []
        principal = PrincipalContext(PRINCIPAL, TOKEN)
        def selected(context, run, refs):
            seen.append((context, run, refs))
            self.assertIs(type(context), PrincipalContext)
            self.assertIsNot(context, principal)
            self.assertEqual(context, principal)
            return AuthorizedEvidenceSelection(run, refs, ())
        connection = self.connection()
        export = bind_run_portable_report_storage(connection, principal, RUN, read_evidence=selected)
        report = json.loads(export(location_ids=(OTHER,)))
        self.assertEqual(report["evidence"][0]["status"], "missing")
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0][1:], (RUN, (OTHER,)))
        self.refuse("invalid_evidence", lambda: self.bind(self.connection())(location_ids=(OTHER,)))
        self.refuse("invalid_context", lambda: self.bind(self.connection(), read_evidence=True))

    def test_current_scope_is_captured_and_original_context_not_reused(self):
        principal = PrincipalContext(PRINCIPAL, TOKEN)
        connection = self.connection()
        seen = []
        def selected(context, run, refs):
            seen.append(context)
            return AuthorizedEvidenceSelection(run, refs, ())
        export = bind_run_portable_report_storage(connection, principal, RUN, read_evidence=selected)
        object.__setattr__(principal, "principal_id", OTHER)
        object.__setattr__(principal, "token_digest", "b" * 64)
        export()
        self.assertEqual(seen, [PrincipalContext(PRINCIPAL, TOKEN)])
        self.assertTrue(all(p["principal"] == PRINCIPAL and p["token"] == TOKEN for _, p in connection.calls))

    def test_revoked_foreign_and_rotated_authority_refuse(self):
        for value in (None, OTHER):
            connection = self.connection()
            connection.authorities = repeat(value)
            self.refuse("forbidden", self.bind(connection))
            self.assertEqual([query for query, _ in connection.calls], [AUTHORITY_SQL])
        connection = self.connection()
        connection.authorities = iter((PRINCIPAL, PRINCIPAL, None))
        self.refuse("forbidden", self.bind(connection))
        self.assertTrue(all(result.closed == 1 for result in connection.results))

    def test_output_authority_revocation_and_dead_connection_discard_bytes(self):
        for action in ("revoke", "invalidate"):
            connection = self.connection()
            original = report_capability.compose_portable_report
            def changed(*args, **kwargs):
                report = original(*args, **kwargs)
                if action == "revoke": connection.authorities = repeat(None)
                else: connection.invalidated = True
                return report
            with patch.object(report_capability, "compose_portable_report", side_effect=changed):
                self.refuse("forbidden", self.bind(connection))

    def test_connection_guards_and_result_settlement(self):
        for field, value in (("closed", True), ("invalidated", True), ("isolation", "REPEATABLE READ")):
            connection = self.connection()
            setattr(connection, field, value)
            self.refuse("forbidden", self.bind(connection))
            self.assertEqual(connection.calls, [])
        connection = self.connection()
        connection.on_close = lambda result: setattr(connection, "invalidated", True) if result.is_page else None
        self.refuse("forbidden", self.bind(connection))
        self.assertTrue(all(result.closed == 1 for result in connection.results))

    def test_empty_ahead_and_invalid_reference_coverage(self):
        report = json.loads(self.bind(self.connection([empty()]))())
        self.assertEqual(report["windows"][0]["timeline"]["entries"], [])
        ahead = self.connection([empty()])
        with self.assertRaises(RunTimelineStorageError) as caught:
            self.bind(ahead)(after_sequence=1)
        self.assertEqual(caught.exception.code, "cursor_ahead")
        self.assertIsNone(caught.exception.__context__)
        self.assertEqual([query for query, _ in ahead.calls].count(PAGE_SQL), 1)
        revoked = self.connection([empty()])
        revoked.authorities = iter((PRINCIPAL, PRINCIPAL, None))
        self.refuse("forbidden", lambda: self.bind(revoked)(after_sequence=1))
        failed = self.connection()
        failed.page_failure = True
        self.refuse("reader_failed", self.bind(failed))
        dead = self.connection([empty()])
        dead.on_close = lambda result: setattr(dead, "invalidated", True) if result.is_page else None
        self.refuse("forbidden", lambda: self.bind(dead)(after_sequence=1))
        dead_at_authority_close = self.connection([empty()])
        def invalidate_final_authority(result):
            if (not result.is_page and sum(not item.is_page for item in dead_at_authority_close.results) == 3):
                dead_at_authority_close.invalidated = True
        dead_at_authority_close.on_close = invalidate_final_authority
        self.refuse("forbidden", lambda: self.bind(dead_at_authority_close)(after_sequence=1))
        def invalid(context, run, refs):
            return AuthorizedEvidenceSelection(run, refs, (), coverage="whole_case")
        self.refuse("invalid_evidence", lambda: self.bind(self.connection(), read_evidence=invalid)())

    def test_existing_timeline_interface_and_sql_sequence_unchanged(self):
        connection = Connection()
        page = bind_run_timeline_storage(connection, PrincipalContext(PRINCIPAL, TOKEN), RUN)()
        self.assertEqual(page.next_after, 1)
        self.assertEqual([query for query, _ in connection.calls], [AUTHORITY_SQL, PAGE_SQL, AUTHORITY_SQL])
        with self.assertRaises(TypeError):
            bind_run_timeline_storage(self.connection(), PrincipalContext(PRINCIPAL, TOKEN), RUN)(location_ids=())


if __name__ == "__main__":
    unittest.main()
