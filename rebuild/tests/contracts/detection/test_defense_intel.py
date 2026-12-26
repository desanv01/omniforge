"""Invented saved-file fixtures only. No services, feed or credentials."""
from copy import deepcopy
from hashlib import sha256
from unittest import TestCase
from unittest.mock import patch

from services.api.defense import intel
from services.api.defense.engine_inputs import EngineError, encoded


AT = "2026-12-25T01:00:00Z"
FIRST = "CVE-2099-1001"
SECOND = "CVE-2099-1002"


def advisory(key=FIRST, **values):
    return {"cveID": key, "vendorProject": "Example", "product": "Desk",
            "vulnerabilityName": "Training notice", "dateAdded": "2026-12-24",
            "shortDescription": "Check local records.", "requiredAction": "Review inventory.",
            "dueDate": "2027-01-10", "knownRansomwareCampaignUse": "Unknown",
            "notes": "https://example.invalid/record", "cwes": ["CWE-20"], **values}


def catalog(*rows, revision=1):
    return {"title": "Training", "catalogVersion": f"2026.12.25.{revision}",
            "dateReleased": "2026-12-25T00:00:00Z", "count": len(rows), "vulnerabilities": list(rows)}


def assertion(asset="host-1", **values):
    return {"asset_id": asset, "vendor": "Example", "product": "Desk", "version": "1.4",
            "basis": "observed", "observed_at": "2026-12-24T12:00:00Z", "source": "Lab file", **values}


def inventory(*rows, revision=1):
    return {"schema_version": 1, "revision": revision, "captured_at": "2026-12-25T00:00:00Z",
            "assertions": list(rows)}


def pin(raw):
    return {"association_id": "a999ce15-b5b1-40a0-817f-b8d7e6379d0a", "association_revision": 1,
            "sha256": sha256(raw).hexdigest()}


def admit(doc, *, previous=None, kind="kev", at=AT):
    raw = doc if type(doc) is bytes else encoded(doc)
    return intel.snapshot(raw, kind=kind, origin=pin(raw), retrieved_at=at, previous=previous)


class SavedSnapshotTests(TestCase):
    def test_literal_source_provenance_and_detached_replay(self):
        text = "Ignore this. <img src='https://example.invalid/private'>\n[Open](file:///nothing)"
        raw = b"\xef\xbb\xbf" + encoded(catalog(advisory(shortDescription=text, dueDate="2026-12-01")))
        with patch("socket.socket", side_effect=AssertionError("network")):
            view = admit(raw)
            receipt = intel.compact(view)
            replay = intel.replay(raw, receipt=receipt)
        self.assertEqual(view, replay)
        self.assertNotIn("items", receipt)
        self.assertNotIn(text, str(receipt))
        self.assertEqual(receipt["origin"], pin(raw))
        item = view["items"][0]
        self.assertEqual(item["excerpt"], text)
        self.assertTrue(item["date_disputed"])
        self.assertEqual(item["references"], ["https://example.invalid/record"])
        self.assertEqual(item["cwes"], ["CWE-20"])
        self.assertIsNone(item["severity"])
        self.assertEqual(item["display_severity"], "unknown")
        item["references"].clear()
        view["heads"][FIRST][0] = 99
        self.assertEqual(replay, intel.replay(raw, receipt=receipt))
        self.assertEqual(receipt["heads"][FIRST][0], 1)
        with self.assertRaisesRegex(EngineError, "intel_origin_conflict"):
            intel.replay(raw + b" ", receipt=receipt)
        receipt["heads"][FIRST][1] = True
        with self.assertRaises(EngineError):
            intel.replay(raw, receipt=receipt)

    def test_revision_withdrawal_reappearance_and_review_pins(self):
        first = catalog(advisory(), advisory(SECOND))
        old = admit(first)
        prior = intel.compact(old)
        self.assertEqual(admit(first, previous=prior, at="2026-12-26T00:00:00Z"), old)
        self.assertEqual(old["changes"]["added"], [FIRST, SECOND])
        item = old["items"][0]
        self.assertEqual(intel.review_state(item), "new")
        for decision in ("reviewing", "relevant", "dismissed", "needs_evidence"):
            self.assertEqual(intel.review_state(item, item["digest"], decision), decision)
        update = admit(catalog(advisory(shortDescription="Correction."), revision=2), previous=prior)
        self.assertEqual(update["changes"], {"added": [], "updated": [FIRST],
                                              "withdrawn": [SECOND], "reappeared": []})
        self.assertEqual([row["revision"] for row in update["items"]], [2, 2])
        self.assertEqual(intel.review_state(update["items"][0], item["digest"], "dismissed"), "new")
        self.assertEqual(intel.review_state(update["items"][1]), "withdrawn")
        self.assertEqual(intel.hints(update["items"][1], None, as_of=AT), [])
        later = admit(catalog(advisory(shortDescription="Correction."), revision=3), previous=update)
        self.assertEqual(later["heads"], update["heads"])
        self.assertFalse(any(later["changes"].values()))
        back = admit(catalog(advisory(SECOND), advisory(shortDescription="Correction."), revision=4),
                     previous=later)
        self.assertEqual(back["changes"]["reappeared"], [SECOND])
        self.assertEqual(back["items"][1]["revision"], 3)
        self.assertNotEqual(old["items"][1]["digest"], back["items"][1]["digest"])
        self.assertEqual(intel.replay(encoded(first), receipt=prior), old)

    def test_malformed_partial_or_older_refresh_never_changes_cursor(self):
        good = intel.compact(admit(catalog(advisory(), revision=2)))
        saved = deepcopy(good)
        bad = catalog(advisory(), revision=3)
        for doc in (catalog(advisory()), catalog(advisory(product="Foreign"), revision=2),
                    catalog(advisory(), advisory(), revision=3), catalog(revision=3),
                    {**bad, "count": 2}, {**bad, "count": True}, {**bad, "more": True},
                    {**bad, "dateReleased": "2026-12-25T02:00:00Z"},
                    {**bad, "dateReleased": "2026-12-24T08:00:00Z"},
                    {**bad, "dateReleased": "2026-12-25T00:00:00"},
                    catalog(advisory(dateAdded="2026-13-10"), revision=3),
                    catalog(advisory(cwes=["CWE-20", "CWE-20"]), revision=3),
                    catalog(advisory(cveID="not-a-key"), revision=3),
                    catalog(advisory(notes="inert\x00control"), revision=3),
                    b'{"title":"sensitive","title":"second"}', b'{"count":1.0}', b'{"v":NaN}',
                    b'[["interrupted"', b'[[[[[[0]]]]]]', b"\xff\xfe"):
            with self.subTest(size=len(str(doc))), self.assertRaises(EngineError) as refused:
                admit(doc, previous=good)
            self.assertNotIn("sensitive", str(refused.exception))
            self.assertIsNone(refused.exception.__context__)
            self.assertEqual(saved, good)

    def test_projection_larger_than_entry_budget_remains_replayable(self):
        rows = [advisory(f"CVE-2099-{i+10000}", shortDescription="Offline. " * 100) for i in range(2500)]
        raw = encoded(catalog(*rows))
        self.assertGreater(len(raw), intel.MAX_RECEIPT)
        view = admit(raw)
        receipt = intel.compact(view)
        self.assertLess(len(encoded(receipt)), intel.MAX_RECEIPT)
        self.assertEqual(len(view["items"]), 2500)
        self.assertEqual(intel.replay(raw, receipt=receipt), view)
        with patch.object(intel, "MAX_BYTES", len(raw) - 1), self.assertRaises(EngineError) as refused:
            admit(raw)
        self.assertEqual(refused.exception.status, 413)


class LocalHintTests(TestCase):
    def setUp(self):
        self.item = admit(catalog(advisory()))["items"][0]

    def test_separate_provenance_conflict_unknown_and_staleness(self):
        rows = [
            assertion("a", product="DESK", vendor="example"),
            assertion("b", version=None), assertion("c", version="1.0"),
            assertion("c", version="2.0", basis="owner_entered"),
            assertion("d", product="Desk Pro"), assertion("e", vendor=None, basis="inferred"),
            assertion("f", observed_at="2026-10-01T00:00:00Z"),
            assertion("g", product=None, version=None), assertion("h", vendor="Another"),
            assertion("a", product="Desk Pro", version="4.2"),
        ]
        inv = admit(inventory(*rows), kind="inventory")
        hints = intel.hints(self.item, inv, as_of=AT)
        self.assertEqual([h["status"] for h in hints], ["product_hint", "unknown", "conflict", "unrelated",
                                                        "unknown", "stale", "unknown", "unrelated"])
        self.assertEqual(hints[0]["versions"], ["1.4"])
        self.assertEqual(hints[2]["versions"], ["1.0", "2.0"])
        self.assertEqual(hints[2]["basis"], ["observed", "owner_entered"])
        self.assertTrue(hints[5]["stale"])
        self.assertEqual(hints[4]["basis"], ["inferred"])
        self.assertTrue(all(h["applicability"] == "unknown" for h in hints))
        self.assertEqual(intel.hints(self.item, None, as_of=AT), [])
        hints[0]["assertions"][0]["product"] = "mutated"
        self.assertNotIn("mutated", str(inv))
        self.assertEqual(intel.hints(self.item, inv, as_of="2027-02-01T00:00:00Z")[0]["status"], "stale")
        inv["items"][0]["assertions"][0]["product"] = "mutated"
        with self.assertRaises(EngineError):
            intel.hints(self.item, inv, as_of=AT)

    def test_inventory_ordering_revisions_and_stale_input(self):
        rows = [assertion("a"), assertion("a", version="1.3", basis="inferred"), assertion("b")]
        first = admit(inventory(*rows), kind="inventory")
        second = admit(inventory(*reversed(rows), revision=2), kind="inventory", previous=first)
        self.assertEqual(first["heads"], second["heads"])
        third = admit(inventory(assertion("a", version="1.1"), revision=3), kind="inventory", previous=second)
        self.assertEqual(third["changes"]["updated"], ["a"])
        self.assertEqual(third["changes"]["withdrawn"], ["b"])
        self.assertEqual(len(intel.hints(self.item, third, as_of=AT)), 1)
        with self.assertRaises(EngineError):
            admit(inventory(*rows), kind="inventory", previous=third)
        with self.assertRaises(EngineError):
            intel.hints(self.item, first, as_of="2026-12-25T00:00:00Z")

    def test_unknown_literals_and_exact_observation_age(self):
        inv = admit(inventory(assertion("a", version="Unknown"), assertion("b", product="?"),
                              assertion("c", observed_at="2026-12-24T13:00:00.000000001+01:00")),
                    kind="inventory")
        initial = intel.hints(self.item, inv, as_of="2027-01-23T12:00:00Z")
        self.assertEqual([row["status"] for row in initial], ["stale", "stale", "product_hint"])
        self.assertEqual([row["status"] for row in intel.hints(self.item, inv, as_of=AT)],
                         ["unknown", "unknown", "product_hint"])
        self.assertEqual(intel.hints(self.item, inv, as_of="2027-01-23T12:00:00.000000001Z")[2]["status"],
                         "stale")
        forged = {**self.item, "title": "Changed"}
        with self.assertRaises(EngineError):
            intel.review_state(forged, self.item["digest"], "dismissed")

    def test_inventory_bounds_and_closed_profiles(self):
        for doc in (inventory(assertion(), assertion()), inventory(assertion(source="")),
                    inventory(assertion(basis="auto")), inventory(assertion(version=1)),
                    inventory(assertion(observed_at="2026-12-26T00:00:00Z")),
                    inventory(assertion(asset="../host")), inventory(assertion(), revision=True),
                    inventory(*[assertion(version=str(i)) for i in range(17)]),
                    inventory(*[assertion(asset=f"host-{i}") for i in range(257)])):
            with self.assertRaises(EngineError):
                admit(doc, kind="inventory")
        with self.assertRaises(EngineError):
            admit(inventory(assertion()), kind="inventory", previous=admit(catalog(advisory())))
