"""Scripted transactions over invented local bytes. No database, server or network."""
from contextlib import contextmanager
from copy import deepcopy
from datetime import datetime, timezone
from hashlib import sha256
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import UUID

from pydantic import ValidationError

from services.api.defense import engine, library as lib
from services.api.defense.contracts import Selection
from services.api.defense.engine_inputs import EngineError, digest, encoded
from services.api.defense.store import entry_digest, stale, unavailable
from services.api.errors import Problem


class Bound(Selection):
    library: lib.Pins | None = None


class Log:
    case_id, owner, case_revision = UUID(int=1), UUID(int=2), 7

    def __init__(self):
        self.conn = self
        self.origins, self.entries, self.operations = {}, {}, {}
        self.exposed = set()
        self.open = False
        self.between = None

    @contextmanager
    def transaction(self, **kwargs):
        assert not self.open and kwargs["write"]
        self.open = True
        snapshot = deepcopy((self.entries, self.operations, self.exposed))
        try:
            yield self
        except Exception:
            self.entries, self.operations, self.exposed = snapshot
            raise
        finally:
            self.open = False
        if self.between:
            callback, self.between = self.between, None
            callback()

    def attach(self, data):
        key = UUID(int=999 + len(self.origins))
        self.origins[key] = data
        return {"association_id": str(key), "association_revision": 1, "sha256": sha256(data).hexdigest()}

    def origin(self, pin, *, limit=2**21):
        if pin.association_id not in self.origins:
            unavailable()
        raw = self.origins[pin.association_id]
        if pin.association_revision != 1 or len(raw) > limit or sha256(raw).hexdigest() != pin.sha256:
            stale()
        return raw

    def append(self, kind, title, body, *, previous=None):
        assert self.open
        key = UUID(int=100 + len(self.entries))
        row = dict(id=key, kind=kind, case_id=self.case_id, owner_id=self.owner, title=title,
                   parent_id=previous["id"] if previous else None,
                   series_id=previous["series_id"] if previous else key,
                   revision=previous["revision"] + 1 if previous else 1,
                   created_at=datetime(2026, 12, 26, tzinfo=timezone.utc), body=encoded(body))
        row["digest"] = entry_digest(row, body)
        self.entries[key] = row, deepcopy(body)
        return key

    def read(self, key):
        return self.entries[key]

    def series(self, key):
        hits = [(row, body) for row, body in self.entries.values() if row["series_id"] == key
                and row["case_id"] == self.case_id and row["owner_id"] == self.owner]
        if not hits:
            unavailable()
        return hits

    def operation(self, action, key, request):
        assert self.open
        old = self.operations.get((action, key))
        signature = digest([action, request])
        if old and old["digest"] != signature:
            stale()
        return (action, key, signature), old

    def finish(self, args, entry, scope, *, phase="committed"):
        assert self.open
        action, key, signature = args
        self.operations[action, key] = {"case": self.case_id, "owner": self.owner,
                                        "entry_id": entry, "state": phase, "digest": signature,
                                        "scope": encoded(scope)}

    def reveal(self, source, action):
        assert self.open
        prior = source in self.exposed
        self.exposed.add(source)
        return prior

    def execute(self, query, args):
        if "SELECT EXISTS(SELECT 1 FROM defense_operations" in str(query):
            seen = any(action == args["action"] and row["case"] == args["case"]
                       and row["owner"] == args["owner"] and row["state"] == "previewed"
                       and row["digest"] == args["request"] and (args["pending"] or row["scope"] == args["scope"])
                       for (action, _), row in self.operations.items())
            return SimpleNamespace(scalar_one=lambda: seen)
        if "SELECT EXISTS" in str(query):
            return SimpleNamespace(scalar_one=lambda: args["source"] in self.exposed)
        assert args == {"case": self.case_id, "owner": self.owner}
        rows = [{**row, "head": len(self.series(row["series_id"]))} for row, _ in self.entries.values()]
        return SimpleNamespace(mappings=lambda: rows)


def line(key, verb, label):
    return encoded({"event_id": key, "fields": {"operation": verb}, "label": label})


def rule(verb):
    return {"name": "Service action", "any": [{"all": [{"field": "verb", "op": "equals",
                                                         "value": verb, "case_sensitive": True}]}]}


def pin(item):
    return item.pin().model_dump(mode="json")


class LibraryTests(unittest.TestCase):
    def setUp(self):
        self.log = Log()
        self.first = line("A", "start", "unknown")
        self.raw = b"\xef\xbb\xbf" + self.first + b"\r\n" + line("B", "stop", "benign")
        self.trial = line("T", "pause", "benign")
        self.origin, self.tuning = self.log.attach(self.raw), self.log.attach(self.trial)
        self.profile_spec = {"kind": "profile", "origin": self.origin, "options": {"field_map": {"verb": "operation"}}}
        self.profile = self.save("profile", self.profile_spec)
        self.left = {"kind": "rule", "profile": pin(self.profile), "rule": rule("start")}
        self.right = {**self.left, "rule": rule("stop")}
        self.correction = {"event_id": "A", "sha256": sha256(self.first).hexdigest(),
                           "origin": "owner", "reason": "Confirmed expected event", "label": "attack"}
        self.dataset = {"kind": "dataset", "profile": pin(self.profile), "tuning": self.tuning,
                        "corrections": [self.correction]}

    def save(self, key, spec):
        request = lib.Save.model_validate_json(encoded({"expected_case_revision": 7, "title": key,
                                                        "reason": "Review evidence", "spec": spec}))
        return lib.save(self.log, key, request)

    def revise(self, item, spec):
        request = lib.Revise.model_validate_json(encoded({"expected_revision": item.revision, "title": item.title,
                                                          "reason": "Corrected configuration", "spec": spec}))
        return lib.revise(self.log, "revision-" + item.title, item.id, request)

    def selection(self):
        pins = {"baseline": pin(self.save("baseline", self.left)), "candidate": pin(self.save("candidate", self.right)),
                "dataset": pin(self.save("dataset", self.dataset))}
        return Bound.model_validate_json(encoded({**self.origin, "title": "Compare", "baseline": self.left["rule"],
            "candidate": self.right["rule"], "options": self.profile_spec["options"],
            "library": pins, **{"tuning_" + name: val for name, val in self.tuning.items()}}))

    def test_frozen_split_label_binding_and_recovery(self):
        selection = self.selection()
        dataset = lib.detail(self.log, selection.library.dataset.id)
        self.assertEqual((dataset.snapshot.evaluation, dataset.snapshot.tuning), (2, 1))
        self.assertEqual(dataset.snapshot.scoring, "event")
        self.assertEqual(dataset.snapshot.members[0].start, 3)
        self.assertNotIn("unknown", dataset.snapshot.model_dump_json())
        self.assertFalse(dataset.prior_exposure)
        self.assertIn(self.origin["sha256"], self.log.exposed)
        self.assertEqual(dataset.blind_status, "not_established")
        self.assertEqual(lib.labels_for(self.log, selection, self.raw, self.trial), {"A": "attack"})
        lib.validate_materialization(dataset, self.profile, self.raw, self.trial)
        with self.assertRaises(Problem):
            lib.validate_materialization(dataset, self.profile, self.raw + b"\n", self.trial)
        result = engine.compare(self.raw, rule("start"), rule("stop"), options=self.profile_spec["options"],
                                tuning=self.trial)
        # The uncorrected baseline cannot masquerade as the corrected dataset.
        with self.assertRaises(Problem):
            lib.validate_result(self.log, selection, self.raw, self.trial, result)
        result["rows"][0]["label"] = "attack"
        result["label_revision_sha256"] = dataset.snapshot.label_revision_sha256
        lib.validate_result(self.log, selection, self.raw, self.trial, result)
        result["rows"][0]["start"] += 1
        with self.assertRaises(Problem):
            lib.validate_result(self.log, selection, self.raw, self.trial, result)

    def test_wrong_origin_rule_mapping_and_digest_refuse(self):
        chosen = self.selection()
        for change in ({"association_id": str(UUID(int=799))}, {"baseline": self.right["rule"]},
                       {"options": {}}, {"tuning_sha256": "f" * 64},
                       {"library": {**chosen.library.model_dump(mode="json"),
                                    "dataset": {**chosen.library.dataset.model_dump(mode="json"), "digest": "0" * 64}}}):
            forged = Bound.model_validate_json(encoded({**chosen.model_dump(mode="json"), **change}))
            with self.assertRaises(Problem):
                lib.labels_for(self.log, forged, self.raw, self.trial)
        with self.assertRaises(Problem):
            lib.labels_for(self.log, chosen, self.raw, None)
        self.log.case_id = UUID(int=321)
        with self.assertRaises(Problem):
            lib.labels_for(self.log, chosen, self.raw, self.trial)

    def test_restore_is_new_revision_without_approval_and_stale_pins_remain_historical(self):
        selection = self.selection()
        old = lib.detail(self.log, selection.library.baseline.id)
        updated = self.revise(old, self.right)
        self.assertEqual(updated.parent, old.pin())
        self.assertEqual(old.snapshot.approval, "not_approved")
        self.assertEqual(self.save("baseline", self.left).revision, 1)
        with self.assertRaises(Problem):
            lib.labels_for(self.log, selection, self.raw, self.trial)
        self.assertEqual(lib.labels_for(self.log, selection, self.raw, self.trial, current=False), {"A": "attack"})
        change = lib.Restore(expected_revision=2, source=old.pin(), reason="Reconsider first version")
        restored = lib.restore(self.log, "restore", old.id, change)
        self.assertEqual(restored.revision, 3)
        self.assertEqual((restored.parent, restored.restored_from), (updated.pin(), old.pin()))
        self.assertEqual(restored.snapshot, old.snapshot)
        self.assertNotEqual(restored.digest, old.digest)
        self.assertEqual(lib.restore(self.log, "restore", old.id, change), restored)
        self.assertEqual(sum(x.historical for x in lib.overview(self.log).items), 2)
        self.revise(self.profile, self.profile_spec)
        self.assertTrue(lib.detail(self.log, restored.id).stale_profile)
        with self.assertRaises(Problem):
            self.save("stale", self.left)

    def test_disallowed_corrections_overlap_and_exposure(self):
        for correction in ({**self.correction, "event_id": "T"}, {**self.correction, "sha256": "f" * 64}):
            with self.assertRaisesRegex(EngineError, "label_source_mismatch"):
                self.save("correction", {**self.dataset, "corrections": [correction]})
        with self.assertRaises(ValidationError):
            self.save("duplicate", {**self.dataset, "corrections": [self.correction, self.correction]})
        same = self.log.attach(line("Q", "START", "benign"))
        with self.assertRaisesRegex(EngineError, "split_overlap"):
            self.save("overlap", {**self.dataset, "tuning": same})
        self.assertFalse(self.log.exposed)
        self.log.exposed.add(self.origin["sha256"])
        saved = self.save("labels", {**self.dataset, "corrections": []})
        self.assertTrue(saved.prior_exposure)
        self.assertIn(self.tuning["sha256"], self.log.exposed)

    def test_saved_query_and_replay_outside_transactions(self):
        spec = {"kind": "filter", "profile": pin(self.profile), "query": {"limit": 1, "group_by": "verb"}}
        methods = lib.evidence.analysis
        original_preview, original_replay = methods.preview, methods.replay

        def checked(call):
            def wrapped(*args, **kwargs):
                self.assertFalse(self.log.open)
                return call(*args, **kwargs)
            return wrapped

        with patch.object(methods, "preview", checked(original_preview)), patch.object(methods, "replay", checked(original_replay)):
            saved = self.save("query", spec)
            self.assertEqual((saved.snapshot.filtered, saved.snapshot.returned), (2, 1))
            self.assertNotIn("start", saved.snapshot.model_dump_json())
            request = lib.Replay(expected_revision=1)
            result = lib.replay(self.log, "replay", saved.id, request)
            self.assertEqual(result.preview["group_count"], 2)
            self.assertEqual(lib.replay(self.log, "replay", saved.id, request), result)
            self.revise(self.profile, self.profile_spec)
            with self.assertRaises(Problem):
                lib.replay(self.log, "replay", saved.id, request)

    def test_revalidate_before_release_and_reject_raw_rule_substitution(self):
        supplied = " \n" + encoded(rule("start")).decode() + "\r\n"
        raw = self.save("verbatim", {**self.left, "raw_source": supplied})
        self.assertEqual(raw.snapshot.source_sha256, sha256(supplied.encode()).hexdigest())
        with self.assertRaises(ValidationError):
            self.save("wrong", {**self.right, "raw_source": supplied})
        with self.assertRaises(ValidationError):
            self.save("dup", {**self.left, "raw_source": supplied.replace('"name":', '"name":"x","name":')})
        self.log.between = lambda: self.log.origins.clear()
        with self.assertRaises(Problem):
            self.save("refused", self.dataset)
        self.assertEqual(len(self.log.entries), 2)
        self.assertNotIn(("library_save", "refused"), self.log.operations)
        self.assertFalse(self.log.exposed)

    def test_evidence_or_receipt_tampering_fails_closed(self):
        saved = self.save("dataset", self.dataset)
        _, body = self.log.entries[saved.id]
        body["snapshot"]["members"][0]["sha256"] = "f" * 64
        with self.assertRaises(Problem):
            lib.validate_snapshot(self.log, saved.id)
        self.log.entries[self.profile.id][1]["snapshot"]["receipt"]["mapping_sha256"] = "0" * 64
        with self.assertRaises(Problem):
            lib.detail(self.log, self.profile.id)

    def test_unversioned_selection_and_historic_engine_pins(self):
        selection = self.selection()
        plain = Selection.model_validate(selection.model_dump(exclude={"library"}))
        self.assertIsNone(lib.labels_for(self.log, plain, self.raw, self.trial))
        with patch.object(engine, "ENGINE", "later-version"):
            with self.assertRaises(Problem):
                lib.labels_for(self.log, selection, self.raw, self.trial)
            self.assertEqual(lib.labels_for(self.log, selection, self.raw, self.trial, current=False),
                             {"A": "attack"})

    def test_duplicate_selection_acknowledgement_and_origin_recheck_after_replay(self):
        raw = self.first + b"\n" + self.first
        other = self.save("duplicate profile", {**self.profile_spec, "origin": self.log.attach(raw)})
        spec = {"kind": "dataset", "profile": pin(other)}
        with self.assertRaisesRegex(EngineError, "review_exclusions"):
            self.save("duplicates", spec)
        partial = {**spec, "acknowledge_exclusions": True}
        with self.assertRaisesRegex(EngineError, "review_exclusions"):
            self.save("duplicates", partial)
        review = lib.exclusions(self.log, "review", lib.ExclusionRequest(expected_case_revision=7, profile=other.pin()))
        accepted = lib.save(self.log, "duplicates", lib.Save.model_validate_json(encoded({
            "expected_case_revision": 7, "title": "duplicates", "reason": "Review evidence",
            "spec": partial, "exclusion_review_sha256": review.review_sha256})))
        self.assertEqual([m.exclusion for m in accepted.snapshot.members], [None, "duplicate"])
        self.assertEqual((accepted.snapshot.evaluation, accepted.snapshot.excluded), (1, 1))
        self.log.between = lambda: self.log.origins.clear()
        with self.assertRaises(Problem):
            lib.replay(self.log, "replay", self.profile.id, lib.Replay(expected_revision=1))
        self.assertNotIn(("library_replay", "replay"), self.log.operations)
