"""Invented Terraform JSON fixtures for the read-only plan evidence profile."""

from dataclasses import FrozenInstanceError, asdict
from hashlib import sha256
import json
import unittest
from unittest.mock import patch

from packages.contracts.detection import terraform_plan_evidence as tf


def resource(address="example_item.sample", actions=("create",), **metadata):
    return {"address": address, "mode": "managed", "change": {"actions": list(actions)}, **metadata}


def plan(*changes, **metadata):
    return {"format_version": "1.2", "resource_changes": list(changes), **metadata}


def parse(body, *, source="invented-plan", **json_options):
    return tf.parse_terraform_plan_evidence(json.dumps(body, **json_options).encode(), source_id=source)


class TerraformPlanEvidenceTests(unittest.TestCase):
    def test_exact_versions_and_reported_coverage(self):
        for version in ("1.0", "1.1", "1.2"):
            with self.subTest(version=version):
                evidence = parse(plan(resource(), format_version=version))
                self.assertEqual((evidence.status, evidence.format_version, evidence.coverage),
                                 ("supported", version, "unknown"))
                self.assertIsNone(evidence.applyable)
        evidence = parse({"format_version": "1.2", "configuration": {}, "complete": True,
                          "errored": False, "applyable": False})
        self.assertEqual((evidence.status, evidence.coverage, evidence.changes), ("supported", "complete", ()))
        self.assertFalse(evidence.applyable)

    def test_distinguishes_change_kinds_and_keeps_source_pointers(self):
        expected = {
            ("no-op",): "no_op", ("create",): "create", ("read",): "read",
            ("update",): "update", ("delete",): "delete", ("forget",): "forget",
            ("delete", "create"): "replace_delete_first", ("create", "delete"): "replace_create_first",
            ("create", "forget"): "replace_forget",
        }
        changes = [resource(f"example_item.sample[{index}]", actions, mode="data" if actions == ("read",) else "managed")
                   for index, actions in enumerate(expected)]
        evidence = parse(plan(*changes))
        self.assertEqual({row.actions: row.kind for row in evidence.changes}, expected)
        self.assertEqual([row.json_pointer for row in evidence.changes],
                         [f"/resource_changes/{index}" for index in range(len(changes))])
        self.assertEqual(evidence.changes[2].mode, "data")

    def test_original_identity_and_stable_address_identity_are_separate(self):
        addr = 'module.child[0].example_item.sample["safe-key"]'
        row = resource(addr, ("delete", "create"), previous_address="example_item.old[1]")
        body = plan(row, resource(addr, ("delete",), deposed="deafbeef"))
        original = json.dumps(body, indent=2).encode()
        evidence = tf.parse_terraform_plan_evidence(original, source_id="invented-plan")
        compact = parse(body, source="invented-plan-copy", separators=(",", ":"))
        self.assertEqual(evidence.source_id, "invented-plan")
        self.assertEqual(evidence.source_sha256, sha256(original).hexdigest())
        self.assertEqual(evidence.byte_count, len(original))
        self.assertNotEqual(evidence.source_sha256, compact.source_sha256)
        self.assertEqual(evidence.changes, compact.changes)
        current, deposed = evidence.changes
        self.assertEqual(current.address, deposed.address)
        self.assertEqual(current.address.sha256, sha256(addr.encode()).hexdigest())
        self.assertEqual(current.address.display, 'module.child[0].example_item.sample["<redacted>"]')
        self.assertEqual(current.previous_address.display, "example_item.old[1]")
        self.assertEqual(deposed.deposed, "deafbeef")
        with self.assertRaises(FrozenInstanceError):
            evidence.source_id = "changed"

    def test_payload_values_are_skipped_even_if_sensitivity_marks_are_absent(self):
        secret = "synthetic-secret-value"
        row = resource('module.child["key\\\"part"].example_item.sample["' + secret + '"]', ("no-op",),
                       provider_name=secret, action_reason=secret)
        row["change"].update(before={"token": secret}, after={"token": secret},
                             before_sensitive={"secret_field": True}, after_unknown={"hidden": True},
                             replace_paths=[[secret]], generated_config=secret,
                             importing={"id": secret, "identity": {"token": secret}})
        body = plan(row, variables={"token": {"value": secret}}, planned_values={"values": [secret]},
                    configuration={"provider_config": {"example": {"credential": secret}}},
                    prior_state={"values": [secret]}, output_changes={"secret_output": {"after": secret}},
                    resource_drift=[{"change": {"after": secret}}], action_invocations=[{"input": secret}])
        original_loads = json.loads

        def metadata_only(token):
            self.assertNotEqual(token, json.dumps(secret))
            return original_loads(token)

        with patch.object(tf.json, "loads", side_effect=metadata_only):
            evidence = parse(body)
        encoded = json.dumps(asdict(evidence))
        for forbidden in (secret, "secret_field", "secret_output", "before", "after", "provider_config"):
            self.assertNotIn(forbidden, encoded)
        self.assertTrue(evidence.changes[0].importing)
        self.assertTrue(evidence.action_invocations_present)
        self.assertEqual(evidence.changes[0].address.display,
                         'module.child["<redacted>"].example_item.sample["<redacted>"]')

    def test_incomplete_and_errored_plans_keep_observations_without_claiming_coverage(self):
        for metadata, coverage, deferred in (({"complete": False}, "incomplete", False),
                                              ({"deferred_changes": [{"ignored": "synthetic"}]}, "incomplete", True),
                                              ({"deferred_action_invocations": [{}]}, "incomplete", False),
                                              ({"complete": False, "errored": True}, "errored", False)):
            with self.subTest(metadata=metadata):
                evidence = parse(plan(resource(), applyable=False, **metadata))
                self.assertEqual((evidence.status, evidence.coverage, evidence.deferred_resource_changes),
                                 ("supported", coverage, deferred))
                self.assertEqual(len(evidence.changes), 1)

    def test_unsupported_inputs_and_row_semantics_do_not_echo_rejected_tokens(self):
        for body in (plan(resource(), format_version="1.3"), plan(resource(), format_version="2.0"),
                     {"format_version": "1.0", "terraform_version": "1.3.0", "values": {}},
                     {"format_version": "1.2"}):
            with self.subTest(body=body):
                evidence = parse(body)
                self.assertEqual((evidence.status, evidence.coverage, evidence.changes),
                                 ("unsupported", "unknown", ()))
        evidence = parse(plan(resource(actions=("synthetic-new-action",), mode="synthetic-new-mode")))
        row = evidence.changes[0]
        self.assertEqual((row.kind, row.actions, row.mode), ("unsupported", None, "unsupported"))
        self.assertNotIn("synthetic-new", repr(evidence))

    def test_malformed_input_returns_no_partial_rows_and_binds_exact_bytes(self):
        invalid = [b"", b"\xff", b"[]", b"{}", b'{"format_version":"1.2","configuration":{}} []',
                   b'{"format_version":"1.2","resource_changes":[],"resource_chang\\u0065s":[]}',
                   b'{"format_version":"1.2","resource_changes":[],"ignored":{"secret":NaN}}',
                   b'{"format_version":"1.2","resource_changes":[],"ignored":[true,]}']
        invalid.extend(json.dumps(body).encode() for body in (
            plan(resource(), resource()), plan(resource(), resource("wrong shape")),
            plan(resource(), resource("example_item.other", ())),
            plan(resource(), resource("example_item.other", (None,))),
            plan(resource(), complete="false"), plan(resource(), deferred_changes={}),
            plan(resource(), resource_changes={}), plan(resource('example_item.sample["mismatched]')),
        ))
        for raw in invalid:
            with self.subTest(raw=raw):
                evidence = tf.parse_terraform_plan_evidence(raw, source_id="invented-plan")
                self.assertEqual((evidence.status, evidence.coverage, evidence.changes), ("malformed", "unknown", ()))
                self.assertEqual(evidence.source_sha256, sha256(raw).hexdigest())

    def test_byte_depth_and_row_limits(self):
        oversize = b" " * (tf.MAX_PLAN_BYTES + 1)
        evidence = tf.parse_terraform_plan_evidence(oversize, source_id="invented-plan")
        self.assertEqual((evidence.status, evidence.source_sha256), ("limit_exceeded", None))
        depth = tf.MAX_JSON_DEPTH + 1
        deep = b'{"format_version":"1.2","resource_changes":[],"ignored":' + b"[" * depth + b"null" + b"]" * depth + b"}"
        rows = plan(*(resource(f"example_item.sample[{i}]") for i in range(tf.MAX_RESOURCE_CHANGES + 1)))
        for raw in (deep, json.dumps(rows).encode()):
            with self.subTest(size=len(raw)):
                evidence = tf.parse_terraform_plan_evidence(raw, source_id="invented-plan")
                self.assertEqual((evidence.status, evidence.changes), ("limit_exceeded", ()))
                self.assertEqual(evidence.source_sha256, sha256(raw).hexdigest())


if __name__ == "__main__":
    unittest.main()
