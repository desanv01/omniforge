"""Fake observation ports only: no tokens, accounts, JOSE, sessions or network."""

from dataclasses import FrozenInstanceError, replace
import importlib
import json
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

from services.api.identity import contracts as identity


class OwnerBindingTests(unittest.TestCase):
    def setUp(self):
        self.owner = uuid4()
        self.policy = identity.OwnerIdentityPolicy(self.owner, "https://owner-id.invalid", enabled=True)
        self.binding = identity.OwnerBindingSnapshot(self.owner, self.policy.issuer, "Opaque-subject-1")
        self.observed = identity.AdapterObservation(self.owner, self.policy.issuer, self.binding.subject)
        self.port = Mock(spec=["observe_owner_identity"])
        self.port.observe_owner_identity.return_value = self.observed

    def decision(self, *, policy=None, binding=None, unpaired=False):
        return identity.assess_owner_binding(self.policy if policy is None else policy,
                    None if unpaired else self.binding if binding is None else binding,
                    observation_port=self.port).metadata()

    def test_default_disabled_does_not_call_port(self):
        policy = identity.OwnerIdentityPolicy(self.owner, self.policy.issuer)
        result = self.decision(policy=policy)
        self.assertEqual((result["status"], result["reason_code"]), ("disabled", "policy_disabled"))
        self.port.observe_owner_identity.assert_not_called()

    def test_matching_snapshots_are_only_unverified_candidate_never_auth(self):
        result = self.decision()
        self.assertEqual(result["status"], "candidate")
        self.assertEqual(result["reason_code"], "snapshot_match_requires_verification")
        self.assertFalse(result["authenticated"])
        self.assertEqual(result["provenance"], "unverified")
        self.assertTrue(result["requires_trusted_adapter"])
        self.port.observe_owner_identity.assert_called_once_with()

    def test_unpaired_and_revoked_reject_without_observation(self):
        self.assertEqual(self.decision(unpaired=True)["reason_code"], "unpaired")
        self.assertEqual(self.decision(binding=replace(self.binding, state="revoked"))["reason_code"], "revoked")
        self.port.observe_owner_identity.assert_not_called()

    def test_foreign_or_stale_binding_denies_before_port(self):
        for fields, expected in (({"owner_principal_id": uuid4()}, "foreign_owner"),
                                 ({"issuer": "https://other-id.invalid"}, "issuer_mismatch"),
                                 ({"revision": 2}, "stale_revision"), ({"epoch": 1}, "stale_epoch")):
            self.assertEqual(self.decision(binding=replace(self.binding, **fields))["reason_code"], expected)
        self.port.observe_owner_identity.assert_not_called()

    def test_policy_epoch_or_revision_increase_rejects_historical_snapshot(self):
        self.assertEqual(self.decision(policy=replace(self.policy, expected_epoch=1))["reason_code"], "stale_epoch")
        self.assertEqual(self.decision(policy=replace(self.policy, expected_revision=2))["reason_code"], "stale_revision")

    def test_exact_observation_tuple_including_opaque_case_and_issuer_slash(self):
        for fields, expected in (({"owner_principal_id": uuid4()}, "foreign_owner"),
                                 ({"issuer": self.policy.issuer + "/"}, "issuer_mismatch"),
                                 ({"subject": self.binding.subject.lower()}, "subject_mismatch"),
                                 ({"binding_revision": 2}, "stale_revision"),
                                 ({"binding_epoch": 1}, "stale_epoch")):
            self.port.observe_owner_identity.return_value = replace(self.observed, **fields)
            result = self.decision()
            self.assertEqual((result["status"], result["reason_code"]), ("rejected", expected))
            self.assertFalse(result["authenticated"])

    def test_raw_claims_headers_boolean_and_verified_flag_do_not_establish_identity(self):
        for value in (True, False, "Opaque-subject-1", {"sub": self.binding.subject, "verified": True},
                      {"email": "owner@invalid", "groups": ["admins"]},
                      {"X-Principal-ID": str(self.owner), "Remote-User": "owner"}):
            self.port.observe_owner_identity.return_value = value
            self.assertEqual(self.decision()["reason_code"], "invalid_observation")
        result = identity.assess_owner_binding({"enabled": True, "verified": True}, self.binding,
                                               observation_port=self.port).metadata()
        self.assertEqual(result["reason_code"], "invalid_snapshot")

    def test_unavailable_or_throwing_port_is_fixed_failure_without_retry(self):
        marker = "synthetic-private-upstream-detail"
        for value in (None, RuntimeError(marker), KeyboardInterrupt()):
            self.port.reset_mock()
            self.port.observe_owner_identity.side_effect = value if isinstance(value, BaseException) else None
            self.port.observe_owner_identity.return_value = None
            result = self.decision()
            self.assertEqual(result["reason_code"], "observation_unavailable")
            self.port.observe_owner_identity.assert_called_once_with()
            self.assertTrue(marker not in json.dumps(result))

    def test_malformed_policy_and_snapshot_bounds(self):
        for fields in ({"enabled": 1}, {"expected_revision": True}, {"expected_revision": 0},
                       {"expected_epoch": -1}, {"expected_epoch": 9223372036854775808},
                       {"owner_principal_id": str(self.owner)}):
            self.assertEqual(self.decision(policy=replace(self.policy, **fields))["reason_code"], "invalid_snapshot")
        for fields in ({"subject": ""}, {"subject": "x" * 256}, {"subject": "hidden\ntext"},
                       {"state": "active-from-header"}, {"revision": False}, {"epoch": True}):
            self.assertEqual(self.decision(binding=replace(self.binding, **fields))["reason_code"], "invalid_snapshot")

    def test_issuer_is_bounded_exact_https_identifier_not_discovery_input(self):
        for issuer in ("http://owner-id.invalid", "https://user:secret@owner-id.invalid",
                       "https://owner-id.invalid?token=synthetic", "https://owner-id.invalid#fragment",
                       "https://OWNER-ID.invalid", "https://owner-id.invalid/../realm",
                       "https://owner-id.invalid/%2e", "https://owner-id.invalid:99999",
                       "https://owner-id.invalid\\other", "https://" + "x" * 600):
            self.assertEqual(self.decision(policy=replace(self.policy, issuer=issuer))["reason_code"], "invalid_snapshot")

    def test_port_mutation_of_frozen_input_detected(self):
        def observe():
            object.__setattr__(self.binding, "subject", "Changed-subject")
            return self.observed
        self.port.observe_owner_identity.side_effect = observe
        self.assertEqual(self.decision()["reason_code"], "invalid_snapshot")

    def test_redacted_repr_and_fixed_decision_export(self):
        for value in (self.policy, self.binding, self.observed, identity.BindingDecision("raw-private-detail")):
            self.assertIn("<redacted>", repr(value))
            for marker in (str(self.owner), self.policy.issuer, self.binding.subject, "raw-private-detail"):
                self.assertTrue(marker not in repr(value))
        result = identity.BindingDecision("raw-private-detail").metadata()
        self.assertEqual(result["reason_code"], "invalid_snapshot")
        self.assertFalse(result["authenticated"])
        result["authenticated"] = True
        self.assertFalse(identity.BindingDecision("snapshot_match_requires_verification").metadata()["authenticated"])
        with self.assertRaises(FrozenInstanceError):
            self.binding.epoch = 1

    def test_opaque_subjects_are_not_email_linked_or_forced_to_uuid(self):
        subject = "opaque:Case-Sensitive/Not-A-UUID"
        self.port.observe_owner_identity.return_value = replace(self.observed, subject=subject)
        self.assertEqual(self.decision(binding=replace(self.binding, subject=subject))["status"], "candidate")

    def test_import_and_comparison_have_no_network_config_or_store_effects(self):
        with patch("socket.create_connection", side_effect=AssertionError("No network")), \
             patch("pathlib.Path.read_text", side_effect=AssertionError("No config")):
            importlib.import_module("services.api.identity")
            self.assertEqual(self.decision()["status"], "candidate")


if __name__ == "__main__":
    unittest.main(verbosity=2)
