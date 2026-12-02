"""Real timeline/report composition over fake caller-owned read ports only."""
from dataclasses import replace
from datetime import datetime, timezone
import hashlib
import json
import unittest
from unittest.mock import patch
from uuid import UUID

from packages.contracts.evidence.models import Artifact, Location
from packages.contracts.investigation.portable_report import EvidenceInput
from services.api.runs import report_capability as r
from services.api.runs.contracts import RunEvent, RunEventPage


RUN, LOCATION = UUID(int=1), UUID(int=10)
NOW = datetime(2026, 12, 2, tzinfo=timezone.utc)


class Connection:
    closed = False
    invalidated = False
    def close(self): raise AssertionError("connection ownership")
    def execute(self, *args): raise AssertionError("no database")


class Ports:
    def __init__(self):
        self.connection, self.calls = Connection(), []
        self.allowed, self.selection, self.page_effect = True, None, None
    def authority(self):
        self.calls.append("authority")
        return self.allowed
    def page(self, run, after, limit):
        self.calls.append(("page", run, after, limit))
        if self.page_effect: self.page_effect()
        row = RunEvent.model_construct(run_id=run, sequence=after + 1, type="succeeded",
            attempt_id=None, occurred_at=NOW, payload={"secret":"PRIVATE_PAYLOAD"}, schema_version=1)
        return RunEventPage.model_construct(run_id=run, items=[row], next_after=after + 1,
                                            has_more=limit == 1, schema_version=1)
    def evidence(self, run, refs):
        self.calls.append(("evidence", run, refs))
        return self.selection if self.selection is not None else r.AuthorizedEvidenceSelection(run, refs, ())
    def bind(self, run=RUN):
        return r.bind_authorized_portable_run_report(self.connection, run,
            current_authority=self.authority, read_page=self.page, read_evidence=self.evidence)


def evidence(content=b"PRIVATE_BODY", identity=LOCATION, verified=True):
    digest = hashlib.sha256(content).hexdigest()
    location = Location(id=identity, association_id=UUID(int=11), sha256=digest,
                        kind="bytes", start=0, end=len(content))
    artifact = Artifact(id=UUID(int=12), sha256=digest, bytes=len(content), path="blobs/" + digest)
    return EvidenceInput(location, artifact, content if verified else None)


class AuthorizedReportProof(unittest.TestCase):
    def refusal(self, code, callback):
        with self.assertRaises(r.RunReportCapabilityError) as caught: callback()
        self.assertEqual(caught.exception.code, code)
        self.assertIsNone(caught.exception.__context__)
        self.assertIsNone(caught.exception.__cause__)
        self.assertNotIn("PRIVATE", str(caught.exception))

    def test_authorized_fixed_run_partial_resumable_window(self):
        ports = Ports()
        result = ports.bind()(after_sequence=7, limit=1, location_ids=(LOCATION,))
        self.assertIs(type(result), bytes)
        report = json.loads(result)
        timeline = report["windows"][0]["timeline"]
        self.assertEqual((timeline["run_id"], timeline["after_sequence"], timeline["next_after"]), (str(RUN), 7, 8))
        self.assertTrue(timeline["has_more"] and timeline["partial"])
        self.assertEqual(report["evidence"][0]["status"], "missing")
        self.assertEqual(report["claim_verification"], "not_performed")
        self.assertIn(("page", RUN, 7, 1), ports.calls)
        self.assertIn(("evidence", RUN, (LOCATION,)), ports.calls)
        self.assertEqual(ports.calls[-1], "authority")
        self.assertNotIn(b"PRIVATE_PAYLOAD", result)

    def test_verified_unverified_and_missing_evidence_remain_metadata_only(self):
        for supplied in (evidence(), evidence(verified=False)):
            ports = Ports()
            ports.selection = r.AuthorizedEvidenceSelection(RUN, (LOCATION,), (supplied,))
            raw = ports.bind()(location_ids=(LOCATION,))
            self.assertEqual(json.loads(raw)["evidence"][0]["status"],
                             "verified_supplied_bytes" if supplied.original_bytes is not None else "supplied_unverified")
            self.assertNotIn(b"PRIVATE_BODY", raw)
            self.assertNotIn(b"PRIVATE_PAYLOAD", raw)

    def test_revocation_at_output_discards_composed_report(self):
        ports = Ports()
        export = ports.bind()
        original = r.compose_portable_report
        def revoke(*args, **kwargs):
            report = original(*args, **kwargs)
            ports.allowed = False
            return report
        with patch.object(r, "compose_portable_report", side_effect=revoke):
            self.refusal("forbidden", export)
        # Revocation is sticky for this bound capability.
        ports.allowed = True
        self.refusal("forbidden", export)

    def test_dead_invalidated_and_inactive_connections_never_reacquire(self):
        for closed, invalidated in ((True, False), (False, True), (None, False), (False, None)):
            ports = Ports()
            ports.connection.closed, ports.connection.invalidated = closed, invalidated
            self.refusal("forbidden", ports.bind())
            self.assertEqual(ports.calls, [])
        ports = Ports()
        ports.allowed = 1
        self.refusal("forbidden", ports.bind())
        self.assertNotIn("page", [x[0] for x in ports.calls if type(x) is tuple])
        ports = Ports()
        ports.page_effect = lambda: setattr(ports.connection, "invalidated", True)
        self.refusal("forbidden", ports.bind())
        ports = Ports()
        original = r.compose_portable_report
        def invalidate(*args, **kwargs):
            result = original(*args, **kwargs)
            ports.connection.invalidated = True
            return result
        with patch.object(r, "compose_portable_report", side_effect=invalidate):
            self.refusal("forbidden", ports.bind())

    def test_invalid_coverage_or_reference_scope_is_refused(self):
        base = r.AuthorizedEvidenceSelection(RUN, (LOCATION,), (evidence(),))
        for selection in (replace(base, run_id=UUID(int=2)), replace(base, requested_location_ids=()),
                          replace(base, coverage="whole_case"), replace(base, evidence=[evidence()]),
                          replace(base, evidence=(evidence(identity=UUID(int=99)),)),
                          replace(base, evidence=(evidence(), evidence())),
                          object.__new__(r.AuthorizedEvidenceSelection)):
            ports = Ports()
            ports.selection = selection
            self.refusal("invalid_evidence", lambda: ports.bind()(location_ids=(LOCATION,)))

    def test_explicit_bounds_and_refs_before_reads(self):
        for args in ({"after_sequence": True}, {"after_sequence": -1}, {"limit": 0}, {"limit": 101},
                     {"location_ids": []}, {"location_ids": (LOCATION, LOCATION)},
                     {"location_ids": tuple(UUID(int=i + 1) for i in range(33))}):
            ports = Ports()
            self.refusal("invalid_window", lambda: ports.bind()(**args))
            self.assertEqual(ports.calls, [])
        ports = Ports()
        raw = ports.bind()(limit=100)
        self.assertLessEqual(len(raw), r.MAX_REPORT_BYTES)
        self.refusal("invalid_context", lambda: ports.bind(UUID(int=0)))

    def test_fixed_dependency_refusals_and_report_bound(self):
        ports = Ports()
        def fail(*args): raise ValueError("PRIVATE_READER")
        ports.page = fail
        self.refusal("reader_failed", ports.bind())
        ports = Ports()
        ports.evidence = fail
        self.refusal("invalid_evidence", ports.bind())
        ports = Ports()
        with patch.object(r, "compose_portable_report", side_effect=ValueError("PRIVATE_REPORT")):
            self.refusal("report_failed", ports.bind())
        ports = Ports()
        with patch.object(r, "MAX_REPORT_BYTES", 1):
            self.refusal("report_failed", ports.bind())

    def test_original_payload_attribute_is_not_read(self):
        original = RunEvent.__getattribute__
        def guard(self, name):
            if name == "payload": raise AssertionError("PRIVATE_PAYLOAD")
            return original(self, name)
        ports = Ports()
        with patch.object(RunEvent, "__getattribute__", guard):
            self.assertNotIn(b"PRIVATE_PAYLOAD", ports.bind()())

    def test_callback_private_signals_and_forged_metadata_have_no_hooks_or_chain(self):
        calls = []
        class HookDict(dict):
            def get(self, *args):
                calls.append("get")
                raise ValueError("PRIVATE_METADATA")
            def __getitem__(self, key):
                calls.append("getitem")
                raise ValueError("PRIVATE_METADATA")
            def __iter__(self):
                calls.append("iter")
                raise ValueError("PRIVATE_METADATA")
        class OverriddenCode(r._Refusal):
            @property
            def code(self):
                calls.append("code")
                raise ValueError("PRIVATE_CODE")
        class CodeValue:
            def __hash__(self):
                calls.append("hash")
                raise ValueError("PRIVATE_CODE")
            def __eq__(self, other):
                calls.append("eq")
                raise ValueError("PRIVATE_CODE")
        missing = r._Refusal.__new__(r._Refusal)
        overridden = OverriddenCode.__new__(OverriddenCode)
        forged = r._Refusal("forbidden")
        forged.__dict__ = HookDict(code="PRIVATE_METADATA")
        modified = r._Refusal("forbidden")
        modified.code = CodeValue()
        for failure in (missing, overridden, forged, modified):
            for phase, expected in (("evidence", "invalid_evidence"), ("page", "reader_failed"),
                                    ("authority", "forbidden")):
                ports = Ports()
                def fail(*args, failure=failure): raise failure
                setattr(ports, phase, fail)
                self.refusal(expected, ports.bind())
                self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
