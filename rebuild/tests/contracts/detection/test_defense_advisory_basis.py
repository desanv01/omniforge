"""Synthetic, transaction-scoped advisory investigation and archive replay."""
from collections import defaultdict
from hashlib import sha256
import json
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch
from uuid import UUID

from pydantic import ValidationError

from services.api.defense import inbox, inbox_models as wire, intel, scenarios, store
from services.api.defense.engine_inputs import EngineError, encoded
from services.api.errors import Problem
from test_defense_inbox import LocalCase, NOW
from test_defense_intel import FIRST, SECOND, advisory, catalog, inventory, assertion
from test_defense_scenarios import definition, review_request


class Case(LocalCase):
    def append(self, kind, title, body, *, previous):
        store._entry_bytes(kind, title, body)
        return super().append(kind, title, body, previous=previous)

    def read(self, key, kind=None):
        row, body = super().read(key)
        if kind is not None and row["kind"] != kind:
            store.unavailable()
        return row, body

    def series(self, key):
        return [(row, store.decode(row)) for row in self.rows.values() if row["series_id"] == key]


class AdvisoryBasisTests(TestCase):
    def setUp(self):
        self.case = Case()
        clock = patch.object(inbox, "datetime")
        clock.start().now.return_value = NOW
        self.addCleanup(clock.stop)

    def save(self, doc, previous=None, kind="kev"):
        value = wire.ImportSnapshot(kind=kind, origin=self.case.pin(doc),
                                    expected_case_revision=5, previous_id=previous)
        return inbox.import_snapshot(self.case, str(value.origin.association_id), value).snapshot

    def decide(self, asset=None, finding=None):
        current = inbox.read(self.case, wire.OpenItem(id=FIRST))
        req = wire.Review(id=FIRST, expected_case_revision=5, snapshot_id=current.snapshot.id,
                          item_digest=current.item.digest, previous_id=current.item.decision_id,
                          inventory_id=current.inventory.id if current.inventory else None, asset_id=asset,
                          state="relevant", priority="high", reason="Check the supplied inventory.", finding=finding)
        saved = inbox.review(self.case, "decision-" + str(req.previous_id), req).decision
        p = current.passage
        self.citation = dict(current.snapshot.origin.model_dump(mode="json"), start=p.start, end=p.end)
        self.ref = dict(id=FIRST, item_revision=current.item.revision, item_digest=current.item.digest,
                        snapshot_id=str(current.snapshot.id), snapshot_revision=current.snapshot.revision,
                        snapshot_digest=current.snapshot.digest, decision_sha256=saved.decision_sha256,
                        decision_id=str(saved.decision_id), decision_revision=saved.revision,
                        passage_sha256=p.digest, passage_kind=p.kind)
        return saved

    def request(self, **changes):
        fields = definition(basis="advisory", basis_citation=self.citation, advisory=self.ref)
        return scenarios.Start.model_validate_json(encoded(dict(fields, expected_case_revision=5, **changes)))

    def start(self, key="new", **changes):
        with self.case.transaction(write=True):
            return scenarios.start(self.case, key, self.request(**changes))

    def open(self, key):
        with self.case.transaction():
            return scenarios.detail(self.case, key)

    def test_full_catalog_bound_actual_record_and_stable_replay(self):
        # Decoy CVE in an earlier value, escaped keys and identifier, multibyte
        # prelude and BOM. No caller-selected substring identifies a review.
        selected = encoded(advisory()).replace(b'"cveID"', b'"cve\\u0049D"').replace(b"CVE-", b"CV\\u0045-")
        raw = (b"\xef\xbb\xbf" + encoded(catalog(advisory(SECOND, product="港", notes=FIRST), advisory()))
               .replace(b'"vulnerabilities"', b'"vulner\\u0061bilities"').replace(encoded(advisory()), selected))
        raw = raw[:3] + b" " * (intel.MAX_BYTES - len(raw)) + raw[3:]
        snap = self.save(raw)
        self.decide()
        self.assertGreater(self.citation["start"], 2 << 20)
        self.assertEqual(raw[self.citation["start"]:self.citation["end"]], selected)
        self.assertEqual(self.ref["passage_kind"], "record")
        record = self.start()
        self.assertEqual(record, self.start())
        self.assertEqual(self.open(record.id), record)
        self.assertEqual(record.advisory.model_dump(mode="json"), self.ref)
        self.assertEqual(record.history[0].basis_sha256, sha256(selected).hexdigest())
        self.assertNotIn("Review inventory.", record.model_dump_json())
        self.assertNotIn("Review inventory.", self.case.rows[record.id]["body"].decode())
        del self.case.artifacts[snap.origin]
        with self.assertRaises(Problem):
            self.open(record.id)

    def test_large_single_record_only_identifier_and_untouched_bounds(self):
        raw = encoded(catalog(advisory())).replace(b'"cveID":', b'"cveID":' + b" " * 70000)
        self.save(raw)
        self.decide()
        self.assertEqual(self.ref["passage_kind"], "identifier")
        self.assertEqual(raw[self.citation["start"]:self.citation["end"]], encoded(FIRST))
        self.assertEqual(self.start().history[0].basis_sha256, sha256(encoded(FIRST)).hexdigest())
        for change in ({"end": self.citation["start"] + 65537}, {"start": 1, "end": 70000}):
            with self.assertRaises(ValidationError):
                self.request(basis_citation=dict(self.citation, **change))
        beyond = dict(self.citation, start=3 << 20, end=(3 << 20) + 4)
        with self.assertRaises(ValidationError):
            self.request(basis_citation=beyond, advisory=None)
        with self.assertRaises(ValidationError):
            review_request(1, "check", evidence=[dict(beyond, role="supporting")])

    def test_wrong_pins_decoy_and_duplicate_refuse_before_append(self):
        with self.assertRaises(EngineError):
            self.save(catalog(advisory(), advisory()))
        raw = encoded(catalog(advisory(SECOND, notes=FIRST), advisory()))
        self.save(raw)
        self.decide()
        for field, value in dict(id=SECOND, item_revision=2, item_digest="0" * 64,
                                 snapshot_id=str(UUID(int=88)), snapshot_revision=2, decision_revision=2,
                                 snapshot_digest="b" * 64, decision_sha256="d" * 64,
                                 decision_id=str(UUID(int=999)), passage_kind="identifier",
                                 passage_sha256="1" * 64).items():
            with self.subTest(field=field), self.assertRaises(Problem):
                self.start(advisory=dict(self.ref, **{field: value}))
        left = raw.index(encoded(FIRST))
        with self.assertRaises(Problem):
            self.start(basis_citation=dict(self.citation, start=left, end=left + len(encoded(FIRST))),
                       advisory=dict(self.ref, passage_sha256=sha256(encoded(FIRST)).hexdigest(),
                                     passage_kind="identifier"))
        with self.assertRaises(Problem):
            self.start(basis_citation=dict(self.citation, association_revision=2))
        self.assertEqual(len(self.case.rows), 2)

    def test_new_decision_then_withdrawal_retire_current_and_preserve_history(self):
        snapshot = self.save(catalog(advisory()))
        self.decide()
        first = self.start()
        review = review_request(1, "check", conclusion="insufficient", gaps=["Missing source"])
        with self.case.transaction(write=True):
            scenarios.review(self.case, "r", first.id, review)
        old = self.ref
        self.decide()
        record = self.open(first.id)
        self.assertTrue(record.stale and record.reviews[0].historical and record.history[0].historical)
        with self.assertRaises(Problem):
            self.start("late", advisory=old)
        with self.case.transaction(write=True), self.assertRaises(Problem):
            scenarios.review(self.case, "no", first.id, review.model_copy(update={"expected_revision": 2}))
        revise = scenarios.Revise.model_validate_json(encoded(dict(
            definition(basis="advisory", basis_citation=self.citation, advisory=self.ref),
            expected_revision=2, reason="Use the second review.")))
        with self.case.transaction(write=True), patch.object(intel, "replay", wraps=intel.replay) as replay:
            current = scenarios.revise(self.case, "v", first.id, revise)
            self.assertEqual(replay.call_count, 1)
        self.assertFalse(current.stale)
        self.assertEqual(current.history[0].definition.advisory, first.advisory)
        self.assertEqual(current.advisory.decision_revision, 2)
        self.save(catalog(advisory(SECOND), revision=2), snapshot.id)
        self.assertTrue(self.open(first.id).stale)
        self.assertIsNone(inbox.read(self.case, wire.OpenItem(id=FIRST)).passage)

    def _require_original(self, origin):
        record = self.start()
        before = self.case.rows.copy()
        del self.case.artifacts[origin]
        for action in (lambda: self.start("late"), lambda: self.open(record.id)):
            with self.assertRaises(Problem):
                action()
        self.case.artifacts[origin] = b"replaced"
        with self.assertRaises(Problem):
            self.open(record.id)
        self.assertEqual(self.case.rows, before)

    def test_linked_inventory_requires_current_original(self):
        item = self.save(inventory(assertion()), kind="inventory")
        self.save(catalog(advisory()))
        self.decide(asset="host-1")
        self._require_original(item.origin)

    def test_linked_finding_requires_current_original(self):
        self.save(catalog(advisory()))
        finding = self.case.pin(b"Owner observation")
        self.decide(finding=finding)
        self._require_original(finding)

    def test_archive_only_resolution_and_linked_inventory_retirement(self):
        inventory_one = self.save(inventory(assertion()), kind="inventory")
        self.save(catalog(advisory()))
        self.decide(asset="host-1")
        record = self.start()
        self.save(inventory(assertion(version="2"), revision=2), inventory_one.id, "inventory")
        self.assertTrue(self.open(record.id).stale)
        groups = defaultdict(list)
        for row in self.case.rows.values():
            groups[row["series_id"]].append((row, store.decode(row)))
        graph = SimpleNamespace(groups=groups, case_id=self.case.case_id, owner=self.case.owner,
                                origin=lambda pin, *, limit: self.case.artifacts[pin])
        self.assertEqual(scenarios.validate_history(graph, groups[record.id]), self.open(record.id))
        decision = record.advisory.decision_id
        row, saved = groups[decision][0]
        altered = dict(saved, reason="Another rationale")
        groups[decision] = [(dict(row, body=encoded(altered), digest=store.entry_digest(row, altered)), altered)]
        substituted = SimpleNamespace(groups=groups, case_id=graph.case_id, owner=graph.owner, origin=graph.origin)
        with self.assertRaises(Problem):
            scenarios.validate_history(substituted, groups[record.id])
        del groups[decision]
        missing = SimpleNamespace(groups=groups, case_id=graph.case_id, owner=graph.owner, origin=graph.origin)
        with self.assertRaises(Problem):
            scenarios.validate_history(missing, groups[record.id])

    def test_citation_only_payloads_keep_old_shape(self):
        self.save(catalog(advisory()))
        decision = self.decide()
        legacy = decision.model_dump(mode="json", exclude={"decision_sha256"})
        self.assertEqual(wire.Decision.model_validate_json(encoded(legacy)).model_dump(mode="json"), legacy)
        request = scenarios.Start.model_validate_json(encoded(dict(
            definition(basis="advisory", basis_citation=dict(association_id=str(UUID(int=8)),
                                                             association_revision=1, sha256="a" * 64,
                                                             start=0, end=1)), expected_case_revision=5)))
        self.assertNotIn("advisory", json.loads(request.model_dump_json()))
        self.assertNotIn("advisory", request.model_dump())
