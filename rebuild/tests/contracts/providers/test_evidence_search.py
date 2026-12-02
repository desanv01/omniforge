"""Synthetic ports only; no engine, artifact store, secret or provider transport."""
from dataclasses import asdict, replace
import hashlib
import unittest
from unittest.mock import patch
from uuid import UUID, uuid4

from packages.contracts.investigation.exact_search import Snapshot, SuppliedEvidence, search
from services.api.providers.evidence_search import (
    EvidenceSearchError, SelectedEvidence, bind_evidence_search,
)


class EvidenceSearchTests(unittest.TestCase):
    def setUp(self):
        self.case, self.association = uuid4(), uuid4()
        self.raw = b"banana banana"
        self.digest = hashlib.sha256(self.raw).hexdigest()
        self.item = SelectedEvidence(self.association, 2, self.digest, len(self.raw))
        self.snapshot = Snapshot(str(self.case), (SuppliedEvidence(str(self.case),
            str(self.association), 2, self.digest, len(self.raw), self.raw),))
        self.calls, self.authorizations = [], []
        self.allowed = True

    def authority(self):
        self.authorizations.append(1)
        return self.allowed

    def port(self, query, *, limit, cursor):
        self.calls.append((query, limit, cursor))
        return search(self.snapshot, query, limit=limit, cursor=cursor)

    def bind(self, port=None, authority=None, selection=None):
        return bind_evidence_search(self.case, (self.item,) if selection is None else selection,
            authorize=self.authority if authority is None else authority,
            search_selected=self.port if port is None else port)

    def refused(self, execute, args, code):
        with self.assertRaises(EvidenceSearchError) as raised:
            execute(args)
        self.assertEqual(raised.exception.code, code)
        self.assertNotIn("PRIVATE", str(raised.exception))
        self.assertTrue(raised.exception.__suppress_context__ or raised.exception.__context__ is None)

    def test_paged_literal_candidates_are_detached_metadata_only(self):
        execute = self.bind()
        first = execute({"query": "ana", "limit": 2})
        second = execute({"query": "ana", "limit": 2, "cursor": first.next_cursor})
        self.assertEqual(self.calls, [("ana", 2, None), ("ana", 2, first.next_cursor)])
        self.assertEqual(len(self.authorizations), 4)
        self.assertEqual([m.start for m in first.matches + second.matches], [1, 3, 8, 10])
        self.assertEqual(first.total_matches, 4)
        self.assertTrue(first.candidate_only)
        self.assertEqual(first.coverage, "supplied_snapshot_only")
        self.assertIsNone(second.next_cursor)
        self.assertEqual(set(asdict(first.matches[0])),
            {"association_id", "revision", "sha256", "start", "end", "location_id"})
        self.assertNotIn("banana", first.canonical_json())
        self.assertNotIn("original_bytes", first.canonical_json())
        # These objects are candidates only: no admitted-location collection,
        # reader, citation callback or answer context is accepted or updated.
        self.assertFalse(hasattr(first, "read_range"))
        self.assertFalse(hasattr(first, "locations"))

    def test_empty_explicit_selection(self):
        snapshot = Snapshot(str(self.case), ())
        result = self.bind(selection=(), port=lambda q, **kw: search(snapshot, q, **kw))({"query": "x"})
        self.assertEqual(result.matches, ())
        self.assertEqual(result.total_matches, 0)

    def test_invalid_arguments_never_reach_authority_or_port(self):
        execute = self.bind()
        for args in ({"query": "ana", "case_id": str(self.case)}, {"query": " "},
                     {"query": "ana", "limit": True}, {"query": "ana", "limit": 101},
                     {"query": "\x00"}, {"query": "é" * 129},
                     {"query": "ana", "cursor": "PRIVATE"}, [], None):
            with self.subTest(args=args):
                self.refused(execute, args, "invalid_arguments")
        self.assertEqual(self.calls, [])
        self.assertEqual(self.authorizations, [])

    def test_invalid_trusted_context_is_rejected_at_binding(self):
        selections = ([self.item], (self.item, self.item), (replace(self.item, declared_bytes=True),),
            (replace(self.item, revision=True),), (replace(self.item, sha256="PRIVATE"),),
            (replace(self.item, association_id=UUID(int=0)),), (self.item,) * 33)
        for selection in selections:
            with self.subTest(selection=selection), self.assertRaises(EvidenceSearchError) as error:
                self.bind(selection=selection)
            self.assertEqual(error.exception.code, "invalid_context")
        with self.assertRaises(EvidenceSearchError):
            bind_evidence_search(str(self.case), (), authorize=self.authority, search_selected=self.port)
        self.assertEqual(self.calls, [])

    def test_denial_exception_and_non_boolean_authority_fail_closed(self):
        def broken():
            raise RuntimeError("PRIVATE authority")
        for callback in (lambda: False, lambda: 1, broken):
            self.refused(self.bind(authority=callback), {"query": "ana"}, "forbidden")
        self.assertEqual(self.calls, [])

    def test_revocation_after_search_prevents_disclosure(self):
        def revoke(q, **kw):
            page = self.port(q, **kw)
            self.allowed = False
            return page
        self.refused(self.bind(port=revoke), {"query": "ana"}, "forbidden")
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(len(self.authorizations), 2)

    def test_port_errors_are_fixed_and_authority_is_rechecked(self):
        def broken(q, **kw):
            raise RuntimeError("PRIVATE bytes or identifier")
        self.refused(self.bind(port=broken), {"query": "ana"}, "search_failed")
        self.assertEqual(len(self.authorizations), 2)
        def revoked_error(q, **kw):
            self.allowed = False
            return broken(q, **kw)
        self.refused(self.bind(port=revoked_error), {"query": "ana"}, "forbidden")

    def test_foreign_stale_and_malformed_page_metadata(self):
        page = search(self.snapshot, "ana")
        variants = [replace(page, case_id=str(uuid4())), replace(page, snapshot_identity="a" * 64),
            replace(page, query_fingerprint="a" * 64), replace(page, schema_version=True),
            replace(page, coverage="whole_case"), replace(page, total_matches=True),
            replace(page, total_matches=1001), replace(page, total_matches=0),
            replace(page, has_more=1), replace(page, next_cursor="PRIVATE"),
            replace(page, matches=list(page.matches)), replace(page, matches=page.matches[::-1]),
            replace(page, matches=(page.matches[0],) * 4), object()]
        for invalid in variants:
            with self.subTest(page=invalid):
                self.refused(self.bind(port=lambda q, **kw: invalid), {"query": "ana"}, "invalid_page")

    def test_match_requires_selected_identity_digest_revision_bounds_and_location(self):
        page = search(self.snapshot, "ana")
        match = page.matches[0]
        variants = [replace(match, association_id=str(uuid4())), replace(match, revision=True),
            replace(match, revision=3), replace(match, sha256="b" * 64), replace(match, start=True),
            replace(match, start=-1), replace(match, end=99), replace(match, end=match.start),
            replace(match, end=match.end + 1), replace(match, location_id=str(uuid4())), object()]
        for invalid in variants:
            with self.subTest(match=invalid):
                altered = replace(page, matches=(invalid,) + page.matches[1:])
                self.refused(self.bind(port=lambda q, **kw: altered), {"query": "ana"}, "invalid_page")

    def test_cursor_context_progress_and_page_limit(self):
        first = search(self.snapshot, "ana", limit=2)
        execute = self.bind()
        self.refused(execute, {"query": "na", "cursor": first.next_cursor}, "invalid_arguments")
        self.assertEqual(self.calls, [])
        for invalid in (replace(first, next_cursor="PRIVATE"), replace(first, has_more=False),
                        replace(first, matches=first.matches[:1])):
            self.refused(self.bind(port=lambda q, **kw: invalid), {"query": "ana", "limit": 2}, "invalid_page")
        full = search(self.snapshot, "ana")
        self.refused(self.bind(port=lambda q, **kw: full), {"query": "ana", "limit": 2}, "invalid_page")

    def test_single_scalar_snapshots_survive_late_mutation(self):
        page = search(self.snapshot, "ana")
        execute = self.bind(port=lambda q, **kw: page)
        # Binding copied selection; caller mutations cannot redirect its scope.
        object.__setattr__(self.item, "sha256", "b" * 64)
        self.assertEqual(execute({"query": "ana"}).matches[0].sha256, self.digest)
        self.authorizations.clear()
        def mutate_at_disclosure():
            self.authorizations.append(1)
            if len(self.authorizations) == 2:
                object.__setattr__(page.matches[0], "end", 999)
                object.__setattr__(page, "case_id", str(uuid4()))
            return True
        # Use the original valid selection for the second independent binding.
        original = SelectedEvidence(self.association, 2, self.digest, len(self.raw))
        execute = bind_evidence_search(self.case, (original,), authorize=mutate_at_disclosure,
                                       search_selected=lambda q, **kw: page)
        result = execute({"query": "ana"})
        self.assertEqual(result.case_id, str(self.case))
        self.assertEqual(result.matches[0].end, 4)
        self.assertIsNot(result.matches[0], page.matches[0])

    def test_output_budget_and_post_validation_authority(self):
        with patch("services.api.providers.evidence_search.MAX_OUTPUT_BYTES", 1):
            self.refused(self.bind(), {"query": "ana"}, "invalid_page")
        self.assertEqual(len(self.authorizations), 2)
        invalid = replace(search(self.snapshot, "ana"), case_id="PRIVATE")
        def revoke(q, **kw):
            self.allowed = False
            return invalid
        self.refused(self.bind(port=revoke), {"query": "ana"}, "forbidden")
