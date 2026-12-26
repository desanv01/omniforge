"""Pure supplied-data fixtures. No service, device, credentials or local evidence files."""
from copy import deepcopy
from datetime import datetime, timezone
from hashlib import sha256
import json
from struct import pack
from unittest import TestCase
from uuid import UUID

from services.api import case_package
from services.api.contracts import ArtifactAssociation, Case
from services.api.defense import archive
from services.api.defense.engine_inputs import digest, encoded
from services.api.workbench import envelope, passive, portable

NOW = datetime(2026, 12, 26, tzinfo=timezone.utc)
CASE = UUID(int=1)
PIN = "d" * 64
STAMP = "2026-12-26T02:03:04+02:00"
ORIGINAL = dict(id="record-1", entity="handbook", method="GET", status=200, attempt=1,
                recorded_at=STAMP, variant="original", aliases=["guide"], freshness="stale", omissions=["body"])
REDACTED = dict(ORIGINAL, id="variant-1", variant="redacted", original_id="record-1", omissions=["body", "headers"])
RETEST = dict(ORIGINAL, id="record-2", attempt=2, recorded_at="2026-12-26T00:04:04Z")
EXAMPLES = {
    "endpoint": dict(event_id="a", timestamp=STAMP, event_type="start", entity="sample-workstation"),
    "windows_events": dict(RecordID="b", SystemTime=STAMP, Computer="sample-workstation", EventID=1,
                           Arrival="2026-12-26T00:03:06.500Z", Outcome="success", GroundTruth="negative"),
    "json_logs": dict(event_id="c", timestamp=STAMP, entity="sample-workstation", event_type="status"),
    "inventory": dict(entity="guide", category="document", aliases=["handbook"], freshness="stale"),
    "dependencies": dict(name="sample", ecosystem="pypi", version="1.0", scope="runtime"),
    "cloud": dict(resource="demo", service="storage", public_access=False),
    "digest_rules": dict(rule_id="example", version="v1", algorithm="sha256", indicators=[PIN], observed_sha256=PIN),
    "indicators": dict(type="sha256", value=PIN),
    "android": dict(package="example.sample", version_code=2, min_sdk=26, target_sdk=31,
                    permissions=["android.permission.CAMERA"], allow_backup=False, backup_rules="declared",
                    signing=dict(certificate_sha256=PIN, schemes=["v2", "v3"])),
    "exchange": ORIGINAL,
}


def supplied(kind, *rows):
    return encoded(dict(version=1, kind=kind, records=list(rows)))


def origin(raw, key=2):
    return ArtifactAssociation(id=UUID(int=key), case_id=CASE, artifact_id=UUID(int=7),
        source_id=UUID(int=100 + key), sha256=sha256(raw).hexdigest(), bytes=len(raw),
        original_name="training.dat", media_type="application/octet-stream", imported_at=NOW,
        publication_status="committed", revision=1)


def packets(count=1):
    header = pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 64, 1)
    data = b"omitted-body" + b"\x08\x00"
    return header + (pack("<IIII", 1766803200, 500, len(data), len(data)) + data) * count


class ReaderTests(TestCase):
    def refused(self, kind, raw, code):
        with self.assertRaises(passive.PassiveError) as caught:
            passive.inspect(origin(raw), raw, kind)
        self.assertEqual(caught.exception.code, code)
        self.assertNotIn("example.sample", str(caught.exception))

    def test_every_profile_success_malformed_unsupported_and_over_limit(self):
        self.assertEqual(set(EXAMPLES) | {"pcap"}, set(passive.KINDS))
        for kind in passive.KINDS:
            with self.subTest(kind=kind):
                if kind == "pcap":
                    raw = packets()
                    self.refused(kind, raw[:-1], "malformed")
                    self.refused(kind, b"unknown", "unsupported")
                    self.refused(kind, packets(129), "limit")
                else:
                    row = EXAMPLES[kind]
                    raw = supplied(kind, row)
                    self.refused(kind, supplied(kind, row, {}), "malformed")
                    self.refused(kind, supplied(kind, dict(row, unsupported=True)), "unsupported")
                    self.refused(kind, supplied(kind, *([row] * 129)), "limit")
                self.refused(kind, b" " * (passive.MAX_BYTES + 1), "limit")
                report = passive.inspect(origin(raw), raw, kind)
                self.assertEqual(report, passive.inspect(origin(raw), raw, kind))
                self.assertEqual(report["confidence"], "supplied_only")
                self.assertIn("source_coverage", report["unknowns"])
                self.assertEqual(report["version"], passive.VERSION)
                self.assertEqual(report["origin"]["sha256"], sha256(raw).hexdigest())
                self.assertEqual(len(report["observations"]), 1)
                self.assertEqual(report["sha256"], digest({k: v for k, v in report.items() if k != "sha256"}))
                other = passive.inspect(origin(raw, 3), raw, kind)
                self.assertNotEqual(report["observations"][0]["id"], other["observations"][0]["id"])

    def test_stable_original_and_limits(self):
        sample = supplied("json_logs", EXAMPLES["json_logs"])
        for delta in (-1, 0):
            raw = sample.ljust(passive.MAX_BYTES + delta)
            self.assertEqual(passive.inspect(origin(raw), raw, "json_logs")["origin"]["bytes"], len(raw))
        for count in (127, 128):
            raw = supplied("json_logs", *(dict(event_id=str(i)) for i in range(count)))
            self.assertEqual(len(passive.inspect(origin(raw), raw, "json_logs")["observations"]), count)
        for raw in (b"\xff", sample[:-1], b'{"version":1,' + sample[1:], sample.decode().encode("utf-16")):
            self.refused("json_logs", raw, "malformed")
        self.refused("json_logs", supplied("json_logs", dict(event_id="a", timestamp="2026-12-26")), "malformed")
        self.refused("json_logs", supplied("json_logs", dict(event_id="a", outcome="invalid")), "unsupported")
        self.refused("json_logs", sample.replace(b'"version":1', b'"version":true'), "unsupported")
        with self.assertRaises(passive.PassiveError):
            passive.inspect(origin(sample), sample + b" ", "json_logs")
        with self.assertRaises(passive.PassiveError):
            passive.inspect(origin(sample).model_copy(update={"publication_status": "pending"}), sample, "json_logs")

    def test_normalization_unknown_coverage_and_clock_disagreement(self):
        raw = supplied("windows_events", EXAMPLES["windows_events"], dict(RecordID="missing"))
        report = passive.inspect(origin(raw), raw, "windows_events")
        first, missing = report["observations"]
        values = first["fields"]
        self.assertEqual((values["event_type"], values["ground_truth"], values["outcome"]), ("1", "negative", "success"))
        self.assertEqual(values["utc_timestamp"], "2026-12-26T00:03:04Z")
        self.assertEqual((values["zone"], values["supplied_timestamp"]), ("+02:00", STAMP))
        self.assertEqual(values["ingestion_delay_ms"], 2500)
        self.assertEqual(report["window"]["missing_timestamp"], 1)
        self.assertEqual(report["window"]["unknown_truth"], 1)
        self.assertIn("arrival", missing["unknowns"])
        self.assertEqual(missing["fields"]["ground_truth"], "unknown")
        raw = supplied("json_logs", dict(EXAMPLES["json_logs"], arrival="2026-12-25T00:01:02Z"))
        obs = passive.inspect(origin(raw), raw, "json_logs")["observations"][0]
        self.assertIsNone(obs["fields"]["ingestion_delay_ms"])
        self.assertIn("ingestion_delay_ms", obs["unknowns"])

    def test_metadata_only_independent_unknowns_and_declarations(self):
        raw = packets()
        report = passive.inspect(origin(raw), raw, "pcap")
        self.assertNotIn("omitted-body", str(report))
        row = report["observations"][0]["fields"]
        self.assertEqual((row["header_start"], row["data_start"], row["data_end"]), (24, 40, len(raw)))
        self.assertEqual(row["timestamp_nanoseconds"], "1766803200000500000")
        raw = supplied("android", EXAMPLES["android"])
        report = passive.inspect(origin(raw), raw, "android")
        self.assertIn("signature_validity", report["unknowns"])
        self.assertFalse(report["observations"][0]["fields"]["allow_backup"])
        self.refused("android", supplied("android", dict(EXAMPLES["android"], allow_backup=0)), "malformed")
        self.refused("android", supplied("android", dict(EXAMPLES["android"], target_sdk=19)), "malformed")
        raw = supplied("digest_rules", dict(EXAMPLES["digest_rules"], observed_sha256=None))
        self.assertIsNone(passive.inspect(origin(raw), raw, "digest_rules")["observations"][0]["fields"]["supplied_match"])
        raw = supplied("cloud", EXAMPLES["cloud"])
        row = passive.inspect(origin(raw), raw, "cloud")["observations"][0]
        self.assertIn("encrypted", row["unknowns"])
        self.assertNotIn("public_access", row["unknowns"])

    def test_exchange_preserves_attempts_variants_and_omissions(self):
        raw = supplied("exchange", ORIGINAL, REDACTED, RETEST)
        rows = passive.inspect(origin(raw), raw, "exchange")["observations"]
        self.assertEqual([r["fields"]["attempt"] for r in rows], [1, 1, 2])
        self.assertEqual(rows[1]["fields"]["original_id"], rows[0]["label"])
        self.assertEqual(rows[1]["fields"]["omissions"], ["body", "headers"])
        self.assertEqual(rows[0]["fields"]["freshness"], "stale")
        self.assertEqual(rows[0]["fields"]["aliases"], ["guide"])
        for row in (dict(REDACTED, attempt=2), dict(REDACTED, original_id="other"),
                    dict(REDACTED, omissions=["headers"]), dict(REDACTED, status=400)):
            self.refused("exchange", supplied("exchange", ORIGINAL, row), "malformed")


class FindingTests(TestCase):
    def setUp(self):
        raw = supplied("exchange", ORIGINAL, REDACTED, RETEST, dict(RETEST, id="other", entity="unrelated"))
        self.source = origin(raw)
        self.items = passive.inspect(self.source, raw, "exchange")["observations"]
        case = Case(id=CASE, revision=2, title="Training", objective="Compare receipts",
                    policy_profile_ref="local-read-only-v1", created_at=NOW, updated_at=NOW)
        snapshot = case_package.Snapshot(case=case, origins=[self.source], notes=[])
        self.package = case_package.Package(snapshot, snapshot.manifest(), {self.source.sha256: raw})
        self.rows = []
        self.root = dict(kind="exchange", association_id=str(self.source.id), observation_id=self.items[0]["id"],
                         title="Review state", severity="medium", reason="Observed in the supplied response")
        self.finding = self.append("finding", self.root)
        self.review = self.append("finding_review", dict(finding_id=self.finding, previous_id=self.finding,
            decision="contradicts", severity="low", reason="The sample does not establish current behavior"))
        self.retest = dict(finding_id=self.finding, previous_id=self.review, kind="exchange",
                           association_id=str(self.source.id), observation_id=self.items[2]["id"],
                           outcome="unknown", reason="Later confirmation remains inconclusive")

    def append(self, action, payload):
        prior = {r["id"]: r for r in portable.build(CASE, 2, self.rows)["records"]}
        kind, data, references = passive.propose(action, payload, prior, self.package, {}, {})
        key = str(UUID(int=20 + len(self.rows)))
        self.rows.append(dict(id=key, kind=kind, generation=len(self.rows) + 1, case_revision=2, references=references,
                              data=data, created_at=NOW.isoformat()))
        return key

    def test_missing_time_does_not_reset_order_or_identify_an_unknown_subject(self):
        from services.api.workbench import passive

        def event(stamp, entity="a"):
            fields = dict(utc_timestamp=stamp, entity=entity, event_type="review")
            return dict(kind="json_logs", evidence=dict(observation=dict(fields=fields)), outcome="observed")

        original = event("2026-01-02T00:00:00+00:00")
        chain = [dict(generation=1, data=original), dict(generation=2, data=event(None))]
        with self.assertRaises(ValueError):
            passive._retest(chain, original, event("2025-12-31T00:00:00+00:00"))
        for kind, fields, change in (
                ("cloud", dict(resource="demo", service="storage", region="one"), dict(service="compute")),
                ("cloud", dict(resource="demo", service="storage", region="one"), dict(region="two")),
                ("indicators", dict(type="sha256", value="a"*64), dict(type="label")),
                ("inventory", dict(entity="demo", category="application"), dict(category="host"))):
            data = dict(kind=kind, evidence=dict(observation=dict(label="demo", fields=fields)))
            updated = dict(kind=kind, evidence=dict(observation=dict(label="demo", fields={**fields, **change})))
            with self.assertRaises(ValueError):
                passive._retest([dict(generation=1, data=data)], data, updated)
        unknown = event(None, "unknown")
        with self.assertRaises(ValueError):
            passive._retest([dict(generation=1, data=unknown)], unknown, unknown)
        passive._retest([dict(generation=1, data=unknown)], unknown, dict(unknown, outcome="unknown"))

    def test_v5_roundtrip_with_contrary_severity_and_independent_retest(self):
        self.append("finding_retest", self.retest)
        appendix = portable.build(CASE, 2, self.rows)
        defense = dict(schema=archive.SCHEMA, case_id=str(CASE), case_revision=2, entries=[], exposures=[], operations=[])
        review = dict(schema_version=1, case_id=str(CASE), case_revision=2, version=0,
                      excluded_drafts=0, records=[], links=[], activity=[])
        wire, _ = envelope.prepare(self.package, dict(defense, sha256=digest(defense)),
            dict(review, sha256=digest(review)), appendix, validators=passive.VALIDATORS)
        package, checked, _, restored, history = envelope.decode(wire, validators=passive.VALIDATORS)
        self.assertEqual(history, appendix)
        self.assertEqual(wire, envelope.prepare(package, json.loads(checked.raw), restored, history,
                                                 validators=passive.VALIDATORS)[0])
        original, decision, retest = [r["data"] for r in history["records"]]
        self.assertEqual(original["finding_key"], retest["finding_key"])
        self.assertEqual((original["severity"], decision["previous_severity"], retest["severity"]),
                         ("medium", "medium", "low"))
        self.assertEqual((decision["decision"], retest["revision"]), ("contradicts", 3))
        self.assertEqual(history["records"][-1]["references"], [self.finding, self.review])
        with self.assertRaises(ValueError):
            envelope.decode(wire)

    def test_no_forks_duplicate_findings_reused_attempts_or_unrelated_retests(self):
        with self.assertRaises(passive.PassiveError):
            self.append("finding", self.root)
        for edit in (dict(previous_id=self.finding), dict(finding_id=self.review),
                     dict(observation_id=self.items[0]["id"]), dict(observation_id=self.items[1]["id"]),
                     dict(observation_id=self.items[3]["id"]), dict(association_id=str(UUID(int=999))),
                     dict(outcome="resolved"), dict(reason=""), dict(extra=True)):
            with self.assertRaises(passive.PassiveError):
                self.append("finding_retest", self.retest | edit)
        self.assertEqual(len(self.rows), 2)

    def test_stale_case_and_older_attempt_refused(self):
        request = dict(finding_id=self.finding, previous_id=self.review, decision="uncertain",
                       severity="unknown", reason="Requires another observation")
        prior = {r["id"]: r for r in portable.build(CASE, 2, self.rows)["records"]}
        foreign = deepcopy(self.package)
        foreign.snapshot.case.id = UUID(int=400)
        with self.assertRaises(passive.PassiveError):
            passive.propose("finding_review", request, prior, foreign, {}, {})
        old = dict(RETEST, recorded_at="2025-12-26T00:04:04Z")
        raw = supplied("exchange", ORIGINAL, REDACTED, old)
        self.source = origin(raw)
        snapshot = self.package.snapshot.model_copy(update={"origins": [self.source]})
        self.package = case_package.Package(snapshot, snapshot.manifest(), {self.source.sha256: raw})
        observations = passive.inspect(self.source, raw, "exchange")["observations"]
        self.rows = []
        root = self.append("finding", dict(self.root, observation_id=observations[0]["id"]))
        with self.assertRaises(passive.PassiveError):
            self.append("finding_retest", dict(self.retest, finding_id=root, previous_id=root,
                                               observation_id=observations[2]["id"]))

    def test_semantic_replay_catches_resealed_tampering(self):
        self.append("finding_retest", self.retest)
        for index, edit in ((0, dict(finding_key="0"*64)), (1, dict(previous_severity="critical")),
                            (2, dict(revision=True)), (2, dict(evidence=self.rows[0]["data"]["evidence"]))):
            rows = deepcopy(self.rows)
            rows[index]["data"].update(edit)
            with self.assertRaises(ValueError):
                portable.validate(portable.build(CASE, 2, rows), self.package, {}, {}, validators=passive.VALIDATORS)
        self.rows[-1]["references"] = [self.finding]
        with self.assertRaises(ValueError):
            portable.validate(portable.build(CASE, 2, self.rows), self.package, {}, {}, validators=passive.VALIDATORS)
