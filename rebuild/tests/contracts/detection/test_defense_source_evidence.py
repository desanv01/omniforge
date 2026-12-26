"""Fictional source observations and exact audit comparison links."""
from dataclasses import replace
from hashlib import sha256
import json
from unittest import TestCase
from unittest.mock import Mock
from uuid import UUID

from pydantic import ValidationError

from services.api.defense import engine, source_evidence as source
from services.api.defense.contracts import Origin, Selection
from services.api.defense.engine_inputs import EngineError, encoded


START = "2024-05-01T08:00:00Z"
END = "2024-05-01T09:00:00Z"
TIME = "2024-05-01T08:03:00Z"


def row(key="one", raw='{"action":"login"}', stamp=TIME):
    return {"event_id": key, "_time": stamp, "_raw": raw}


def envelope(*rows, **extra):
    return encoded(dict({"init_offset": 0, "preview": False, "messages": [], "results": list(rows)}, **extra))


def origin(raw, n=1):
    return Origin(association_id=UUID(int=n), association_revision=1, sha256=sha256(raw).hexdigest())


def supplied(raw, **values):
    return source.Supplied(**dict({"origin": origin(raw), "channel": "audit", "source_id": "training",
                                   "start": START, "end": END, "observed_at": "2024-05-01T09:02:00Z",
                                   "transport_complete": True}, **values))


class SourceEvidenceTests(TestCase):
    def test_existing_window_seals_survive_new_profile_registration(self):
        # Pre-integration receipts for these exact fixtures. Prior unresolved
        # windows are also retained history and must not silently change state.
        line = encoded(dict(preview=False, lastrow=True, result=row(stamp="2024-05-01T10:03:00.000000+0200")))
        for profile, raw, successful, unresolved in (
                ("results", envelope(row()),
                 "372e4d5f411afec707468ffce0ee38935602e81df6e7cdf7521fa709f8b24c09",
                 "ca4487b59674b4963d073344b65e427d59daf0ff4806f3de6a283b8b42b1d0df"),
                ("export", line + b"\r\n",
                 "3d48efdc321a8fbbf5d45fba2172d75cebb6e2b91898894e112bcd5cdecd78da",
                 "a46e045d99d4dfe97a7f7ebcc76747f4051f12c45e1987281dbce2376cfaea1f")):
            evidence = source.parse_export(raw, supplied(raw, format=profile))
            self.assertEqual((evidence.status, evidence.digest), ("observed_supplied_window", successful))
            prefixed = b"\xef\xbb\xbf" + raw
            old = source.parse_export(prefixed, supplied(prefixed, format=profile))
            self.assertEqual((old.status, old.digest), ("unresolved", unresolved))

    def test_replay_requires_one_explicit_profile(self):
        raw = encoded(row()) + b"\n"
        for profile in ("results", "export", "csv"):
            evidence = source.parse_export(raw, supplied(raw, format=profile))
            self.assertEqual((evidence.status, evidence.events), ("unresolved", []))
        with self.assertRaises(ValidationError):
            supplied(raw, format="guess")
        with self.assertRaises(EngineError):
            source.parse_export(raw, supplied(raw).model_copy(update={"format": "guess"}))
        first = source.parse_export(raw, supplied(raw, format="jsonl"))
        later = dict(start=END, end="2024-05-01T10:00:00Z", observed_at="2024-05-01T10:02:00Z")
        for profile, data in (("jsonl", encoded(row(stamp=END)) + b"\n"),
                              ("csv", b"event_id,_time,_raw\none,2024-05-01T09:00:00Z,review\n")):
            evidence = source.parse_export(data, supplied(data, format=profile, origin=origin(data, 2), **later))
            self.assertEqual(evidence.status, "observed_supplied_window")
            if profile == "jsonl":
                pair = source.later_window(UUID(int=1), first, UUID(int=2), evidence)
                self.assertEqual(pair.policy_effect, "not_established")
            else:
                with self.assertRaises(EngineError):
                    source.later_window(UUID(int=1), first, UUID(int=2), evidence)

    def test_original_byte_offsets_projection_and_real_engine(self):
        doc = json.loads(envelope(row(raw='{"action":"login","example":"café"}'), row("two", '{"action":"end"}')))
        raw = json.dumps(doc, indent=2, ensure_ascii=False).encode()
        request = supplied(raw)
        log = Mock()
        log.origin.return_value = raw
        evidence = source.observe(log, request)
        log.origin.assert_called_once_with(request.origin, limit=1048576)
        self.assertEqual(evidence.observation_delay_seconds, 120)
        self.assertEqual(evidence.source_coverage, "unknown")
        self.assertEqual(evidence.status, "observed_supplied_window")
        self.assertNotIn("café", evidence.model_dump_json())
        projection = source.project_audit(raw, request)
        self.assertEqual(projection.evidence, evidence)
        rule = dict(name="example", any=[{"all": [{"field": "action", "op": "equals",
                                                   "value": "login", "case_sensitive": True}]}])
        result = engine.compare(projection.original, rule, rule)
        self.assertEqual([r["label"] for r in result["rows"]], ["unknown", "unknown"])
        association = origin(projection.original, 2)
        selection = Selection.model_validate_json(encoded(dict(**association.model_dump(mode="json"),
                                                                title="Fixture", baseline=rule, candidate=rule)))
        binding = source.bind_projection(projection, selection)
        self.assertEqual(binding.projection, association)
        for i, link in enumerate(binding.links):
            fragment = raw[link.source.start:link.source.end]
            self.assertEqual(json.loads(fragment), doc["results"][i])
            self.assertEqual(sha256(fragment).hexdigest(), link.source.sha256)
            self.assertEqual(result["rows"][i]["event_id"], link.source.event_id)
            self.assertEqual(link.projected.sha256, result["rows"][i]["sha256"])
        with self.assertRaises(EngineError):
            source.bind_projection(replace(projection, links=projection.links[::-1]), selection)
        forged = projection.original.replace(b"login", b"other")
        forged_sha = sha256(forged).hexdigest()
        with self.assertRaises(EngineError):
            source.bind_projection(replace(projection, original=forged, projection_sha256=forged_sha),
                                   selection.model_copy(update={"sha256": forged_sha}))
        with self.assertRaises(EngineError):
            source.bind_projection(projection, selection.model_copy(update={"sha256": "0" * 64}))

    def test_audit_and_alert_never_merge_or_inherit_labels(self):
        raw = envelope(row())
        audit = source.parse_export(raw, supplied(raw))
        alert = source.parse_export(raw, supplied(raw, channel="alert"))
        self.assertNotEqual(audit.events[0].stable_id, alert.events[0].stable_id)
        self.assertEqual(alert.rule_attribution, "not_established")
        with self.assertRaises(EngineError):
            source.project_audit(raw, alert.selection)
        for doc in ('{"label":"benign"}', '{"foo":"x","foo":"y"}', '{"ingested_at":"x"}', '{}'):
            raw = envelope(row(raw=doc))
            with self.assertRaises(EngineError):
                source.project_audit(raw, supplied(raw))

    def test_stream_terminal_offset_and_incomplete_frames(self):
        line = encoded(dict(preview=False, offset=0, result=row(stamp="2024-05-01T10:03:00.000000+0200")))
        tail = encoded(dict(preview=False, lastrow=True))
        raw = line + b"\r\n" + tail + b"\n"
        value = source.parse_export(raw, supplied(raw, format="export"))
        self.assertEqual(value.status, "observed_supplied_window")
        self.assertEqual(value.events[0].event_time_utc, TIME)
        self.assertEqual(value.events[0].sha256, sha256(line).hexdigest())
        self.assertTrue(value.terminal)
        empty = source.parse_export(tail, supplied(tail, format="export"))
        self.assertEqual(empty.status, "verified_empty_supplied_window")
        for bad in (b"", line, raw + b"{", raw + tail, raw.replace(b'"offset":0', b'"offset":1'),
                    raw.replace(b"false", b"true"), b'{"error":"denied"}', b'{"preview":false,"preview":true}'):
            value = source.parse_export(bad, supplied(bad, format="export"))
            self.assertEqual((value.status, value.events), ("unresolved", []))

    def test_partial_boundary_limit_future_and_duplicate(self):
        for raw, options, reason in (
                (envelope(row(), preview=True), {}, "preview_or_offset_partial"),
                (envelope(row()), {"transport_complete": False}, "transport_partial_or_truncated"),
                (envelope(row(stamp=END)), {}, "outside_window"),
                (envelope(row()), {"observed_at": TIME}, "window_not_closed_at_observation"),
                (envelope(row(), row()), {}, "duplicate_event_identity"),
                (envelope(row(), row(raw="other")), {}, "conflicting_event_identity"),
                (envelope(*(row(str(i)) for i in range(201))), {}, "row_limit")):
            value = source.parse_export(raw, supplied(raw, **options))
            self.assertIn(reason, value.reasons)
            self.assertEqual(value.status, "unresolved")
            with self.assertRaises(EngineError):
                source.project_audit(raw, value.selection)
        with self.assertRaises(EngineError):
            source.parse_export(b"x", supplied(b"y"))
        with self.assertRaises(EngineError):
            source.parse_export(b"x" * (1048576 + 1), supplied(b"x"))
        with self.assertRaises(ValidationError):
            supplied(b"x", start=END)

    def test_later_windows_require_new_operations_and_independent_evidence(self):
        raw = envelope(row())
        first = source.parse_export(raw, supplied(raw))
        later_raw = envelope()
        later = source.parse_export(later_raw, supplied(later_raw, origin=origin(later_raw, 2),
                                    start=END, end="2024-05-01T10:00:00Z", observed_at="2024-05-01T10:00:01Z"))
        result = source.later_window(UUID(int=3), first, UUID(int=4), later)
        self.assertEqual((result.first_supplied_rows, result.later_supplied_rows), (1, 0))
        self.assertEqual(result.policy_effect, "not_established")
        with self.assertRaises(EngineError):
            source.later_window(UUID(int=3), first, UUID(int=3), later)
