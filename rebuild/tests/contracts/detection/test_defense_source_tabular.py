"""In-memory supplied records only. No reader, source connection or vault."""
from codecs import BOM_UTF8
from datetime import datetime, timezone
from hashlib import sha256
import json
from unittest import TestCase
from uuid import UUID

from services.api import case_package
from services.api.contracts import ArtifactAssociation, Case
from services.api.defense import archive, source_evidence as source, source_tabular as tabular, source_windows, store
from services.api.defense.contracts import Origin
from services.api.defense.engine_inputs import EngineError, digest, encoded


HEADER = b"event_id,_time,_raw\r\n"
STAMP = "2026-01-04T09:04:00+01:00"
LINE = b"one," + STAMP.encode() + b",value"
BAD = "malformed_or_unsupported_export"


def item(event_id="one", stamp=STAMP, value="value"):
    return dict(event_id=event_id, _time=stamp, _raw=value)


def selection(raw, profile, channel="audit", complete=True):
    return source.Supplied(
        channel=channel, source_id="training", start="2026-01-04T08:00:00Z", end="2026-01-04T09:00:00Z",
        observed_at="2026-01-04T09:01:00Z", transport_complete=complete, format=profile,
        origin=Origin(association_id=UUID(int=1), association_revision=1, sha256=sha256(raw).hexdigest()))


def envelope(records, channel="audit", complete=True):
    raw = encoded(dict(init_offset=0, messages=[], preview=False, results=records))
    return raw, selection(raw, "results", channel, complete)


def examples():
    # The first raw field is itself a multiline JSON object. CSV quotes the
    # actual line ending whereas JSONL escapes the same characters.
    first = item("é-1", value='{\r\n"action":"review, café"}')
    second = item("two", value='{"action":"save"}')
    csv_rows = [('é-1,' + STAMP + ',"{\r\n""action"":""review, café""}"').encode(),
                ('two,' + STAMP + ',"{""action"":""save""}"').encode()]
    json_rows = [b" " + encoded(first), encoded(second)]
    for shape, prefix, parts in (("csv", BOM_UTF8 + HEADER, csv_rows), ("jsonl", BOM_UTF8, json_rows)):
        yield shape, prefix + parts[0] + b"\r\n" + parts[1] + b"\n", parts


class TabularTests(TestCase):
    def admitted(self, raw, profile):
        reasons = set()
        rows, terminal = tabular.rows(raw, profile, reasons)
        self.assertEqual((terminal, reasons), (True, set()))
        return rows

    def refused(self, raw, profile, reason=BAD):
        reasons = set()
        self.assertEqual(tabular.rows(raw, profile, reasons), ([], False))
        self.assertEqual(reasons, {reason})
        if type(raw) is bytes and profile in tabular.PROFILES and len(raw) <= source.MAX_BYTES:
            evidence = source.parse_export(raw, selection(raw, profile))
            self.assertEqual(evidence.reasons, [reason])
            self.assertEqual((evidence.events, evidence.status, evidence.terminal, evidence.receipt_sha256),
                             ([], "unresolved", False, None))
            with self.assertRaisesRegex(EngineError, "audit_projection_unavailable"):
                source.project_audit(raw, evidence.selection)

    def test_original_windows_and_projection_link_to_whole_records(self):
        outputs = []
        for profile, raw, parts in examples():
            selected = selection(raw, profile)
            audit = source.parse_export(raw, selected)
            self.assertEqual(audit.profile, tabular.PROFILES[profile])
            self.assertEqual(audit.source_version, tabular.VERSION)
            self.assertEqual((audit.status, audit.terminal, audit.size), ("observed_supplied_window", True, len(raw)))
            self.assertNotIn("café", audit.model_dump_json())
            projected = source.project_audit(raw, selected)
            self.assertEqual(projected.evidence, audit)
            outputs.append(projected)
            pin = Origin(association_id=UUID(int=2), association_revision=1, sha256=projected.projection_sha256)
            binding = source.bind_evaluation_origin(projected, pin)
            self.assertEqual(binding.source, selected)
            self.assertEqual(binding.evidence_sha256, audit.digest)
            self.assertEqual(len(binding.links), len(parts))
            for link, record, expected in zip(binding.links, parts, ("review, café", "save"), strict=True):
                start = raw.index(record)
                self.assertEqual((link.source.start, link.source.end, link.source.sha256),
                                 (start, start + len(record), sha256(record).hexdigest()))
                projected_row = projected.original[link.projected.start:link.projected.end]
                self.assertEqual(sha256(projected_row).hexdigest(), link.projected.sha256)
                self.assertEqual(json.loads(projected_row), dict(event_id=link.event_id,
                    occurred_at="2026-01-04T08:04:00Z", fields={"action": expected}))
            alert = source.parse_export(raw, selection(raw, profile, "alert"))
            self.assertEqual(alert.status, "observed_supplied_window")
            self.assertTrue({e.stable_id for e in alert.events}.isdisjoint(e.stable_id for e in audit.events))
            with self.assertRaisesRegex(EngineError, "audit_projection_unavailable"):
                source.project_audit(raw, alert.selection)
            partial = source.parse_export(raw, selection(raw, profile, complete=False))
            self.assertEqual(partial.reasons, ["transport_partial_or_truncated"])
            self.assertEqual(partial.events, audit.events)
            with self.assertRaises(EngineError):
                source.project_audit(raw, partial.selection)
        left, right = outputs
        self.assertEqual(left.original, right.original)
        self.assertEqual(left.evidence.receipt_sha256, right.evidence.receipt_sha256)
        self.assertNotEqual(left.evidence.digest, right.evidence.digest)
        self.assertNotEqual(left.links, right.links)

    def test_saved_window_and_archive_replay_rederive_the_original_links(self):
        now = datetime(2026, 1, 4, 10, tzinfo=timezone.utc)
        for profile, raw, _ in examples():
            for channel in ("audit", "alert"):
                selected = selection(raw, profile, channel)
                blobs = {selected.origin.sha256: raw}
                projection, links = None, []
                if channel == "audit":
                    capture = source.project_audit(raw, selected)
                    projection = Origin(association_id=UUID(int=2), association_revision=1,
                                        sha256=capture.projection_sha256)
                    links = list(capture.links)
                    blobs[projection.sha256] = capture.original
                record = source_windows.Record(evidence=source.parse_export(raw, selected),
                                               projection=projection, links=links)
                case = Case(id=UUID(int=5), revision=len(blobs) + 1, title="Training", objective="",
                            policy_profile_ref="local-read-only-v1", created_at=now, updated_at=now)
                origins = [ArtifactAssociation(id=UUID(int=i), case_id=case.id, artifact_id=UUID(int=10+i),
                    source_id=UUID(int=20+i), sha256=key, bytes=len(value), original_name=f"row-{i}",
                    media_type="application/octet-stream", imported_at=now, publication_status="committed", revision=1)
                    for i, (key, value) in enumerate(blobs.items(), 1)]
                snapshot = case_package.Snapshot(case=case, origins=origins, notes=[])
                row = dict(id=UUID(int=6), case_id=case.id, series_id=UUID(int=6), parent_id=None, revision=1,
                           created_at=now, kind="source_window", title=f"Saved {channel} window")
                body = record.model_dump(mode="json")
                self.assertEqual(source_windows.validate_entry(row, body, lambda pin: blobs[pin.sha256]), record)

                def package():
                    entry = dict(store.metadata(row), body=body, digest=store.entry_digest(row, body))
                    data = dict(schema=archive.SCHEMA, case_id=str(case.id), case_revision=case.revision,
                                entries=[entry], exposures=[dict(sha256=key, first_action="source_window",
                                first_at=store.timestamp(now)) for key in sorted(blobs)], operations=[])
                    return dict(data, sha256=digest(data))

                valid = archive.validate(package(), snapshot, blobs)
                self.assertEqual(valid.raw, encoded(package()))
                if links:
                    body["links"][0]["source"]["start"] += 1
                else:
                    body["evidence"]["profile"] = source.PROFILE
                with self.assertRaises(ValueError):
                    archive.validate(package(), snapshot, blobs)

    def test_csv_original_bytes_cover_quoted_multiline_record_and_no_delimiter(self):
        first = ('"é-1","' + STAMP + '","start,\r\n""quoted""\nend 漢字"').encode()
        raw = BOM_UTF8 + HEADER + first + b"\r\n" + LINE + b"\n"
        rows = self.admitted(raw, "csv")
        begin = len(BOM_UTF8 + HEADER)
        boundary = begin + len(first)
        self.assertEqual(rows, [
            (item("é-1", value='start,\r\n"quoted"\nend 漢字'), begin, boundary),
            (item(), boundary + 2, len(raw) - 1),
        ])
        self.assertEqual([raw[start:end] for _, start, end in rows], [first, LINE])

    def test_jsonl_preserves_original_escape_spelling_and_whitespace(self):
        first = b' \t' + encoded(item("é", value="München\n日")) + b" "
        second = encoded(item(value="A, B")).replace(b"A,", b"\\u0041,")
        raw = BOM_UTF8 + first + b"\n" + second + b"\r\n"
        rows = self.admitted(raw, "jsonl")
        self.assertEqual([raw[start:end] for _, start, end in rows], [first, second])
        self.assertEqual([row for row, _, _ in rows], [item("é", value="München\n日"), item(value="A, B")])

    def test_profiles_preserve_shipped_ids_clocks_and_channel_separation(self):
        raw = HEADER + b'one,' + STAMP.encode() + b',"{""action"":""review""}"\n'
        jsonl = encoded(item(value='{"action":"review"}')) + b"\r\n"
        csv_records = [row for row, _, _ in self.admitted(raw, "csv")]
        line_records = [row for row, _, _ in self.admitted(jsonl, "jsonl")]
        self.assertEqual(csv_records, line_records)
        self.assertEqual(csv_records[0]["_time"], STAMP)
        audit = source.parse_export(*envelope(csv_records))
        self.assertEqual(audit, source.parse_export(*envelope(line_records)))
        event, = audit.events
        self.assertEqual(event.event_time_utc, "2026-01-04T08:04:00Z")
        self.assertEqual(event.content_sha256, sha256(b'{"action":"review"}').hexdigest())
        projected = source.project_audit(*envelope(csv_records))
        self.assertEqual(projected.links[0].event_id, event.stable_id)
        alert = source.parse_export(*envelope(line_records, channel="alert"))
        self.assertNotEqual(alert.events[0].stable_id, event.stable_id)
        self.assertEqual((alert.actual_ingest, alert.source_coverage, alert.rule_attribution),
                         ("unknown", "unknown", "not_established"))
        with self.assertRaises(EngineError):
            source.project_audit(*envelope(line_records, channel="alert"))
        partial = source.parse_export(*envelope(csv_records, complete=False))
        self.assertEqual(partial.status, "unresolved")
        self.assertIn("transport_partial_or_truncated", partial.reasons)

    def test_identity_conflicts_do_not_disappear_in_a_dictionary(self):
        for tail, reason in ((LINE, "duplicate_event_identity"),
                             (LINE + b"-other", "conflicting_event_identity")):
            data = HEADER + LINE + b"\n" + tail + b"\r\n"
            parsed = self.admitted(data, "csv")
            self.assertEqual(len(parsed), 2)
            lines = b"".join(encoded(row) + b"\n" for row, _, _ in parsed)
            for shape, raw in (("csv", data), ("jsonl", lines)):
                evidence = source.parse_export(raw, selection(raw, shape))
                self.assertEqual((evidence.status, evidence.events), ("unresolved", []))
                self.assertIn(reason, evidence.reasons)

    def test_half_open_boundary_and_fresh_origin_check(self):
        for profile, raw, _ in examples():
            boundary = raw.replace(STAMP.encode(), b"2026-01-04T10:00:00+01:00")
            chosen = selection(boundary, profile)
            result = source.parse_export(boundary, chosen)
            self.assertEqual((result.status, result.reasons), ("unresolved", ["outside_window"]))
            self.assertEqual([event.disposition for event in result.events], ["outside_window"] * 2)
            with self.assertRaisesRegex(EngineError, "source_digest_changed"):
                source.parse_export(raw, chosen)
            with self.assertRaisesRegex(EngineError, "source_too_large"):
                source.parse_export(raw + b" " * source.MAX_BYTES, chosen)

    def test_refuse_bad_csv_without_publishing_a_good_prefix(self):
        for header in (b"event_id,_time,_time\n", b"event_id,_raw,_time\n", b"event_id,_time\n",
                       b"event_id,_time,_raw,label\n", b"\n", BOM_UTF8 * 2 + HEADER):
            self.refused(header + LINE + b"\n", "csv")
        for tail in (b"", b"\xff", LINE + b",extra", b"two,time", LINE + b'"', LINE + b"\rmore",
                     LINE.replace(b"value", b'"unfinished'), LINE.replace(b"value", b'"done"junk'),
                     LINE.replace(b"value", b'""'), BOM_UTF8 + LINE):
            self.refused(HEADER + LINE + b"\n" + tail + b"\n", "csv")

    def test_refuse_bad_jsonl_without_synthesizing_rows(self):
        good = encoded(item())
        for tail in (b"", b"\xff", good[:12], b"[]", b"null", good + good, BOM_UTF8 + good,
                     good.replace(b'"one"', b'"\\ud800"'), good.replace(b'"value"', b'"\\udfff"'),
                     good.replace(b'"one"', b'"one","event_id":"two"'), encoded({"result": item()}),
                     encoded(dict(item(), label="attack")), encoded(item(value={})), encoded(item(value=None)),
                     encoded(item(value=False)), encoded(item(5)), encoded(item(stamp=123))):
            self.refused(good + b"\r\n" + tail + b"\n", "jsonl")
        self.refused((good.decode() + "\n").encode("utf-16") + b"\n", "jsonl")

    def test_literal_identity_and_explicit_offset_required(self):
        for bad in ("", " leading", "x\t", "X" * 201):
            self.refused(encoded(item(bad)) + b"\n", "jsonl")
            self.refused(HEADER + LINE.replace(b"one", bad.encode()) + b"\n", "csv")
        for bad in ("", "2026-01-04", "2026-01-04T08:04:00", "2026-01-04T08:04:00-00:00",
                    "2026-01-04T08:04:00+0000", "2026-01-04T08:04:00+24:00", "2026-02-30T08:04:00Z"):
            self.refused(encoded(item(stamp=bad)) + b"\n", "jsonl")
            self.refused(HEADER + LINE.replace(STAMP.encode(), bad.encode()) + b"\r\n", "csv")

    def test_truncation_empty_and_unrecognized_profiles_are_not_verified_empty(self):
        for profile, raw in (("csv", HEADER + LINE), ("jsonl", encoded(item()))):
            for tail in (raw, raw + b"\r", b"", BOM_UTF8):
                self.refused(tail, profile, "missing_terminal")
        self.refused(HEADER, "csv", "empty_tabular_export")
        self.refused(HEADER, "export", "unsupported_source_mapping")
        self.refused(bytearray(HEADER + LINE + b"\n"), "csv", "unsupported_source_mapping")

    def test_exact_limits_and_virtual_results_expansion(self):
        self.assertEqual((tabular.MAX_ROWS, tabular.MAX_BYTES), (source.MAX_ROWS, source.MAX_BYTES))
        rows = b"".join(encoded(item(str(i))) + b"\n" for i in range(200))
        self.assertEqual(len(self.admitted(rows, "jsonl")), 200)
        self.refused(rows + encoded(item("201")) + b"\n", "jsonl", "row_limit")
        line = LINE.ljust(tabular.MAX_RECORD, b"x")
        self.assertEqual(self.admitted(HEADER + line + b"\r\n", "csv")[0][2], len(HEADER + line))
        self.refused(HEADER + line + b"x\n", "csv", "record_too_large")
        self.refused(HEADER + LINE.replace(b"value", b'"' + b"v\n" * 33000 + b'"') + b"\n",
                     "csv", "record_too_large")
        self.refused(b"x" * tabular.MAX_BYTES + b"\n", "jsonl", "source_too_large")
        expanded = HEADER + b"".join(str(i).encode() + b"," + STAMP.encode() + b"," + b"\t" * 60000 + b"\n"
                                     for i in range(9))
        self.assertLess(len(expanded), tabular.MAX_BYTES)
        self.refused(expanded, "csv", "source_too_large")
