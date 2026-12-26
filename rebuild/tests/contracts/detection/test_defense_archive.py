"""Appendix custody over invented bytes and a scripted transaction, no databases."""
from copy import deepcopy
from datetime import datetime, timezone
from hashlib import sha256
import json
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch
from uuid import UUID

from services.api import case_package
from services.api.contracts import ArtifactAssociation, Case
from services.api.defense import archive, intel, source_evidence, source_windows, store
from services.api.defense.engine_inputs import digest, encoded
from services.api.errors import Problem

if __package__:
    from . import test_defense_case_reports as examples, test_defense_intel as feed
    from . import test_defense_source_evidence as windows
else:
    import test_defense_case_reports as examples, test_defense_intel as feed
    import test_defense_source_evidence as windows


NOW = datetime(2026, 12, 26, tzinfo=timezone.utc)


def _seal(data):
    data["sha256"] = digest({k: v for k, v in data.items() if k != "sha256"})
    return data


def _entry(item):
    row = {**item, "created_at": datetime.fromisoformat(item["created_at"])}
    item["digest"] = store.entry_digest(row, item["body"])


class Rows(list):
    def mappings(self):
        return self

    def one(self):
        row, = self
        return row


class Destination:
    """Enough SQL behavior to check owned readback and parameter scope."""
    def __init__(self, case, owner):
        self.conn, self.case_id, self.case_revision, self.owner = self, case.id, case.revision, owner
        self.writable = True
        self.entries, self.exposures, self.operations, self.events = {}, {}, {}, {}
        self.change = False

    def execute(self, query, args):
        sql = " ".join(str(query).split())
        if sql.startswith("SELECT (SELECT count(*)"):
            assert args == {"case": self.case_id}
            return Rows([dict(entries=len(self.entries), exposures=len(self.exposures),
                              operations=len(self.operations))])
        if sql.startswith("SELECT"):
            assert args["case"] == self.case_id
            if "FROM defense_exposures" in sql:
                return Rows(self.exposures[k] for k in sorted(self.exposures))
            assert args["owner"] == self.owner and "FOR SHARE" in sql
            if "FROM defense_entries" in sql:
                return Rows(self.entries[k] for k in sorted(self.entries))
            assert "FROM defense_operations" in sql
            result = Rows()
            for key, row in sorted(self.operations.items()):
                if row["action"] in args["actions"]:
                    result.append({**row, **self.events[key]})
            return result
        if sql.startswith("INSERT INTO defense_entries"):
            key = args["id"]
            assert args["owner_id"] == self.owner and args["case_id"] == self.case_id
            assert not args["parent_id"] or args["parent_id"] in self.entries
            assert key not in self.entries and args["series_id"] in (key, *self.entries)
            self.entries[key] = dict(args, restored=not self.change)
        elif sql.startswith("INSERT INTO defense_exposures"):
            assert args["case_id"] == self.case_id and args["sha256"] not in self.exposures
            self.exposures[args["sha256"]] = args
        elif sql.startswith("INSERT INTO defense_operations"):
            assert "'archive_history'" in sql and "'committed'" in sql
            assert args["owner"] == self.owner and args["case"] == self.case_id
            assert args["id"] not in self.operations
            self.operations[args["id"]] = dict(id=args["id"], case_id=self.case_id, owner_id=self.owner,
                action="archive_history", state="committed", generation=1, entry_id=args["entry"],
                created_at=args["created"], updated_at=args["updated"], history=args["scope"],
                history_key=args["key_hash"], history_request=args["request_digest"])
        elif sql.startswith("INSERT INTO defense_events"):
            assert "'archived'" in sql and args["id"] not in self.events
            self.events[args["id"]] = dict(event_count=1, last_sequence=1, phase="archived")
        else:
            raise AssertionError(sql)


class ArchiveTests(TestCase):
    def setUp(self):
        example = examples.ReportTests()
        example.setUp()
        self.selection, comparison_id = example._comparison()
        example._scenario()
        log = example.log
        with log.transaction(write=True):
            raw = encoded(feed.catalog(feed.advisory()))
            cursor = intel.compact(intel.snapshot(raw, kind="kev", origin=log.attach(raw), retrieved_at=feed.AT))
            log.append("intel_kev", "Saved KEV catalog", cursor)
        origins = []
        self.blobs = {}
        for i, (key, raw) in enumerate(log.origins.items()):
            seal = sha256(raw).hexdigest()
            self.blobs[seal] = raw
            origins.append(ArtifactAssociation(id=key, case_id=log.case_id, artifact_id=UUID(int=4000+i),
                source_id=UUID(int=5000+i), sha256=seal, bytes=len(raw), original_name=f"item-{i}",
                media_type="application/octet-stream", imported_at=NOW, publication_status="committed", revision=1))
        self.case = Case(id=log.case_id, revision=len(origins)+1, title="Synthetic", objective="",
                         policy_profile_ref="local-read-only-v1", created_at=NOW, updated_at=NOW)
        self.snapshot = case_package.Snapshot(case=self.case, origins=origins, notes=[])
        self.src = Destination(self.case, log.owner)
        self.src.entries = {k: dict(r, restored=False) for k, (r, _) in log.entries.items()}
        original = self.src.entries[comparison_id]
        rerun = UUID(int=1700)
        replay = dict(original, id=rerun, series_id=rerun, parent_id=comparison_id)
        replay["digest"] = store.entry_digest(replay, store.decode(original))
        self.src.entries[rerun] = replay
        self.src.exposures = {s: dict(sha256=s, first_action="library_filter", first_at=NOW) for s in log.exposed}
        self.dst = Destination(self.case, UUID(int=7000))
        # Summaries preserve only inert observations. Application idempotency
        # operations, raw control scopes and authority material stay local.
        for i, (action, state, link) in enumerate((("queue_comparison", "committed", rerun),
                ("queue_kev_refresh", "running", None), ("replay_control", "committed", None))):
            key = UUID(int=8000+i)
            self.src.operations[key] = dict(id=key, case_id=log.case_id, owner_id=log.owner,
                entry_id=link, action=action, state=state, generation=5, created_at=NOW, updated_at=NOW,
                scope=b"private control only", authority_pin="unavailable", key_hash="local only")
            self.src.events[key] = dict(phase=state, event_count=5, last_sequence=5)
        self.data = archive.export(self.src)

    def check(self, data):
        return archive.validate(data, self.snapshot, self.blobs)

    def _writer(self):
        conn = Mock()
        conn.execute.return_value.one.return_value = (0, 0)
        session = SimpleNamespace(case_id=self.case.id, principal=SimpleNamespace(principal_id=self.src.owner))
        return store.Log(conn, session, self.case.revision, True)

    def test_append_refuses_nonportable_metadata_before_sql(self):
        log = self._writer()
        errors = set()
        for title, body in (
            ("Rule", {"selection": {"baseline": {"any": [{"all": [{"value": "/health"}]}]}}}),
            ("Review", {"reason": "cookie: invented"}),
            ("Result", {"result": {"rows": [{"event_id": "Password1"}]}}),
            ("Result", {"result": {"Password1": True}}),
            ("Review", {"nested": ["bad\x00field"]}),
            ("cookie: invented", {}),
            ("/health", {}),
            ("a" * 257, {}),
            ("Review", {"nested": [{"credential_generation": 1}]}),
            ("Review", {"nested": [{"authority_pin": None}]}),
            ("Review", {"nested": [{"approval_digest": "1" * 64}]}),
        ):
            with self.subTest(title=title, body=body), self.assertRaises(Problem) as caught:
                log.append("comparison", title, body)
            error = caught.exception
            self.assertEqual((error.status, error.code, error.category), (422, "nonportable_metadata", "validation"))
            self.assertIsNone(error.__context__)
            errors.add(error.message)
        self.assertEqual(len(errors), 1)
        self.assertNotIn("invented", errors.pop())
        log.conn.execute.assert_not_called()

    def test_aggregate_structure_limits_refuse_before_insert_even_below_byte_cap(self):
        # Two unknown judgments per event with 120 missing field names each.
        missing = [chr(97 + i // 26) + chr(97 + i % 26) for i in range(120)]
        body = {"rows": [{"baseline_missing": missing, "candidate_missing": missing}] * 1000}
        raw = encoded(body)
        self.assertLess(len(raw), store.MAX_BODY)
        self.assertLess(9 * len(raw), store.CASE_BYTES)
        log = self._writer()
        result = log.conn.execute.return_value
        result.one.return_value = (8, len(raw) * 8)
        result.scalars.return_value = (raw,) * 8
        with self.assertRaises(Problem) as raised:
            log.append("comparison", "Coverage", body)
        self.assertEqual(raised.exception.code, "defense_capacity")
        self.assertFalse(any("INSERT INTO" in str(call.args[0]) for call in log.conn.execute.call_args_list))

    def test_structure_budget_includes_envelopes_and_ignores_quoted_delimiters(self):
        from services.api.defense import structure_budget as budget
        raw = encoded({"quoted": '":[,\\\\]' * 100})
        self.assertEqual(budget.check(raw), (1, 1))
        budget.admit(iter([raw, raw]), (2, 2))
        for cap in ((1, 2), (2, 1)):
            with self.assertRaises(ValueError):
                budget.admit(iter([raw, raw]), cap)
        log = self._writer()
        nested = [{}]
        for _ in range(44):
            nested = [nested]
        with self.assertRaises(Problem):
            log.append("comparison", "Coverage", {"nested": nested})
        log.conn.execute.assert_not_called()

    def test_append_preserves_portable_canonical_bodies(self):
        log = self._writer()
        for item in self.data["entries"]:
            key = log.append(item["kind"], item["title"], item["body"])
            statement, row = log.conn.execute.call_args.args
            self.assertIn("INSERT INTO defense_entries", str(statement))
            self.assertEqual((key, item["title"]), (row["id"], row["title"]))
            self.assertEqual(row["body"], encoded(item["body"]))
            self.assertEqual(store.decode(row), item["body"])

    def test_incompatible_historical_entry_stays_readable_but_blocks_whole_export(self):
        for bad_title, bad_reason in (("cookie: invented", "Reviewed"), ("Review", "cookie: invented"),
                                      ("Review", "/health"), ("Review", "Password1")):
            altered = deepcopy(self.data)
            item = next(e for e in altered["entries"] if e["kind"] == "decision")
            item["title"] = bad_title
            item["body"]["reason"] = bad_reason
            _entry(item)
            row = self.src.entries[UUID(item["id"])]
            with patch.dict(row, title=bad_title, body=encoded(item["body"]), digest=item["digest"]):
                before = dict(row)
                self.assertEqual(store.decode(row), item["body"])
                with self.assertRaises(ValueError):
                    archive.export(self.src)
                with self.assertRaises(ValueError):
                    self.check(_seal(altered))
                self.assertEqual(row, before)

    def test_graph_roundtrip_owner_remap_and_inert_history(self):
        validated = self.check(self.data)
        self.assertEqual(validated.raw, encoded(self.data))
        self.assertEqual(sha256(validated.raw).hexdigest(), validated.sha256)
        self.assertEqual(validated.operation_count, 2)
        self.assertIn(b'"observed_state":"running"', validated.raw)
        for fragment in ("owner_id", str(self.src.owner), "private control only", "authority_pin",
                         "credential_generation", "key_hash", "replay_control", "approval_digest"):
            self.assertNotIn(fragment.encode(), validated.raw)
        self.data["entries"].clear()
        archive.insert(self.dst, validated)
        archive.verify(self.dst, validated)
        self.assertEqual(archive.export(self.dst), json.loads(validated.raw))
        self.assertEqual(self.src.exposures.keys(), self.dst.exposures.keys())
        self.assertTrue(all(r["owner_id"] == self.dst.owner and r["restored"] for r in self.dst.entries.values()))
        for k, row in self.dst.entries.items():
            self.assertEqual(row["body"], self.src.entries[k]["body"])
            self.assertEqual(row["digest"], self.src.entries[k]["digest"])
            self.assertEqual(row["created_at"], self.src.entries[k]["created_at"])
        self.assertEqual({o["action"] for o in self.dst.operations.values()}, {"archive_history"})
        self.assertEqual({o["state"] for o in self.dst.operations.values()}, {"committed"})
        self.assertEqual({e["phase"] for e in self.dst.events.values()}, {"archived"})
        with self.assertRaises(ValueError):
            archive.insert(self.dst, validated)

    def test_inert_source_receipt_requires_matching_committed_summary(self):
        data = deepcopy(self.data)
        op = str(UUID(int=9001))
        key = str(UUID(int=8500))
        draft = {"action": "splunk_check", "source_sha256": "1"*64, "source_revision": 1}
        body = {"operation_id": op, "attempt_id": str(UUID(int=9002)), "draft": draft,
                "observed_at": feed.AT, "identity_sha256": "2"*64, "evidence": None}
        receipt = dict(id=key, case_id=data["case_id"], series_id=key, title="Splunk identity check",
                       revision=1, parent_id=None, kind="splunk_check", created_at=store.timestamp(NOW), body=body)
        _entry(receipt)
        data["entries"].append(receipt)
        with self.assertRaises(ValueError):
            self.check(_seal(data))
        data["operations"].append(dict(id=op, entry_id=key, action="queue_splunk_check",
            observed_state="committed", updates=6, abandoned=False, created_at=store.timestamp(NOW),
            updated_at=store.timestamp(NOW)))
        clean = self.check(_seal(data))
        archive.insert(self.dst, clean)
        self.assertEqual(archive.export(self.dst), data)
        self.assertEqual(self.dst.operations[UUID(op)]["action"], "archive_history")
        for field in ("credential_generation", "approval_digest", "endpoint"):
            with patch.dict(draft, {field: "unavailable"}):
                _entry(receipt)
                with self.assertRaises(ValueError):
                    self.check(_seal(data))

    def test_saved_window_requires_both_original_and_projected_exposure(self):
        raw = windows.envelope(windows.row())
        selected = windows.supplied(raw, origin=windows.origin(raw, 9100))
        derived = source_evidence.project_audit(raw, selected)
        projection = windows.origin(derived.original, 9101)
        key = str(UUID(int=9200))
        for projected in (False, True):
            data, blobs = deepcopy(self.data), self.blobs.copy()
            origins = list(self.snapshot.origins)
            sources = [(selected.origin, raw, "range_read")]
            if projected:
                sources.append((projection, derived.original, "source_window"))
            for i, (pin, content, action) in enumerate(sources):
                blobs[pin.sha256] = content
                origins.append(ArtifactAssociation(id=pin.association_id, case_id=self.case.id,
                    artifact_id=UUID(int=9300+i), source_id=UUID(int=9400+i), sha256=pin.sha256,
                    bytes=len(content), original_name=f"window-{i}", media_type="application/json",
                    imported_at=NOW, publication_status="committed", revision=1))
                data["exposures"].append(dict(sha256=pin.sha256, first_action=action, first_at=store.timestamp(NOW)))
            data["exposures"].sort(key=lambda item: item["sha256"])
            data["case_revision"] = len(origins) + 1
            case = self.case.model_copy(update={"revision": data["case_revision"]})
            snapshot = case_package.Snapshot(case=case, origins=origins, notes=[])
            record = source_windows.Record(evidence=derived.evidence, projection=projection if projected else None,
                                           links=list(derived.links) if projected else [])
            entry = dict(id=key, case_id=data["case_id"], series_id=key, title="Saved audit window",
                         revision=1, parent_id=None, kind="source_window", created_at=store.timestamp(NOW),
                         body=record.model_dump(mode="json"))
            _entry(entry)
            data["entries"].append(entry)
            valid = archive.validate(_seal(data), snapshot, blobs)
            self.assertEqual(valid.raw, encoded(data))
            for pin, _, _ in sources:
                missing = deepcopy(data)
                missing["exposures"] = [item for item in missing["exposures"] if item["sha256"] != pin.sha256]
                self.assertEqual(len(missing["exposures"]), valid.exposure_count - 1)
                with self.subTest(projected=projected, omitted=pin.association_id), self.assertRaises(ValueError):
                    archive.validate(_seal(missing), snapshot, blobs)

    def test_missing_changed_and_foreign_originals(self):
        for contents in ({}, {**self.blobs, self.selection.sha256: b"changed"}):
            with self.assertRaises(ValueError):
                archive.validate(self.data, self.snapshot, contents)
        origin = self.snapshot.origins[0]
        with patch.object(origin, "revision", 2), self.assertRaises(ValueError):
            self.check(self.data)
        with patch.object(origin, "case_id", UUID(int=22)), self.assertRaises(ValueError):
            self.check(self.data)
        with patch.object(origin, "publication_status", "pending"), self.assertRaises(ValueError):
            self.check(self.data)

    def test_invalid_seals_extra_fields_shapes_order_and_bounds(self):
        for mutate in (
            lambda d: d.update(extra=True),
            lambda d: d["entries"].reverse(),
            lambda d: d["entries"].append(d["entries"][0]),
            lambda d: d["entries"][0].update(owner_id="forbidden"),
            lambda d: d["entries"][0].update(kind="arbitrary_source"),
            lambda d: d["entries"][0].update(title="not sealed"),
            lambda d: d["exposures"].clear(),
            lambda d: d["exposures"][0].update(first_action="unsafe"),
            lambda d: d["operations"][0].update(approval_digest="f"*64),
            lambda d: d["operations"][0].update(entry_id=None),
            lambda d: d["operations"][1].update(observed_state="pending_replay"),
            lambda d: d["operations"][1].update(updates=True),
        ):
            bad = deepcopy(self.data)
            mutate(bad)
            with self.assertRaises(ValueError):
                self.check(_seal(bad))
        with self.assertRaises(ValueError):
            self.check({**self.data, "sha256": "0"*64})
        with patch.object(archive, "MAX_APPENDIX", 64), self.assertRaises(ValueError):
            self.check(self.data)

    def test_resigned_semantic_tampering_refused(self):
        for kind, mutate in (
            ("library_dataset", lambda v: v["body"]["spec"]["corrections"][0].update(label="benign")),
            ("library_filter", lambda v: v["body"]["snapshot"].update(accepted=0)),
            ("scenario_review", lambda v: v["body"]["evidence_sha256"].__setitem__(0, "0"*64)),
            ("intel_kev", lambda v: v["body"].update(source_version="2099.01.02")),
            ("decision", lambda v: v["body"].update(comparison_digest="e"*64)),
            ("decision", lambda v: v["body"].update(reason="Authorization: private")),
            ("decision", lambda v: v.update(parent_id=v["id"])),
            ("comparison", lambda v: v.update(parent_id=v["id"])),
        ):
            altered = deepcopy(self.data)
            row = next(item for item in altered["entries"] if item["kind"] == kind)
            mutate(row)
            _entry(row)
            with self.assertRaises(ValueError):
                self.check(_seal(altered))

    def test_replay_not_just_entry_and_result_checksums(self):
        from services.api.defense import comparisons
        altered = deepcopy(self.data)
        item = next(i for i in altered["entries"] if i["kind"] == "comparison")
        body = item["body"]
        result = body["result"]
        result["baseline"]["fp"] = 77
        result.pop("result_sha256")
        result["result_sha256"] = digest(["defense-comparison-v1", result])
        body["digest"] = comparisons._content(comparisons._selection(body["selection"]), result)
        _entry(item)
        choice = next(i for i in altered["entries"] if i["kind"] == "decision")
        choice["body"]["comparison_digest"] = body["digest"]
        _entry(choice)
        with self.assertRaises(ValueError):
            self.check(_seal(altered))

    def test_destination_guard_and_exact_readback(self):
        validated = self.check(self.data)
        with patch.object(self.dst, "writable", False), self.assertRaises(ValueError):
            archive.insert(self.dst, validated)
        with patch.object(self.dst, "case_revision", 30), self.assertRaises(ValueError):
            archive.insert(self.dst, validated)
        self.assertFalse(self.dst.entries)
        self.dst.change = True
        with self.assertRaises(ValueError):
            archive.insert(self.dst, validated)
        self.assertTrue(self.dst.entries)  # Caller must roll back the whole transaction.
        for row in self.dst.entries.values():
            row["restored"] = True
        archive.verify(self.dst, validated)
        next(iter(self.dst.operations.values()))["history_key"] = "0"*64
        with self.assertRaises(ValueError):
            archive.verify(self.dst, validated)
