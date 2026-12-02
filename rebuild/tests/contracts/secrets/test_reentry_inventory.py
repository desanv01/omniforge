"""Supplied synthetic metadata only; no keys/config/store/enrollment operations."""

from dataclasses import replace
import hashlib
import json
import unittest
from unittest.mock import patch
from uuid import UUID, uuid4

from adapters.secrets.reentry_inventory import (
    ENDPOINT, MAX_PROFILES, ProfileMetadata, ReentryInventoryError, build_inventory,
)
from adapters.secrets.store import CredentialRef


class InventoryTests(unittest.TestCase):
    def profile(self, **changes):
        return replace(ProfileMetadata(uuid4(), uuid4(), 2, expected_credential_ref=CredentialRef.new()), **changes)

    def error(self, profiles, code="invalid_metadata", **arguments):
        with self.assertRaises(ReentryInventoryError) as result:
            build_inventory(profiles, **arguments)
        self.assertEqual(result.exception.code, code)
        return result.exception

    def test_preserves_expected_identities_without_claiming_configured(self):
        profile = self.profile()
        inventory = build_inventory((profile,))
        kept = inventory.profiles[0]
        self.assertEqual((kept.case_id, kept.profile_id, kept.expected_revision),
                         (profile.case_id, profile.profile_id, 2))
        self.assertEqual(kept.expected_credential_ref, profile.expected_credential_ref)
        self.assertIsNot(kept.expected_credential_ref, profile.expected_credential_ref)
        metadata = inventory.metadata()
        entry = metadata["entries"][0]
        self.assertEqual(entry["status"], "reentry_required")
        self.assertEqual(entry["expected_reference_sha256"], hashlib.sha256(profile.expected_credential_ref.value.encode()).hexdigest())
        self.assertTrue(profile.expected_credential_ref.value not in json.dumps(metadata))
        self.assertFalse(metadata["complete"])

    def test_missing_reference_still_requires_fresh_entry(self):
        entry = build_inventory((self.profile(expected_credential_ref=None),)).metadata()["entries"][0]
        self.assertEqual((entry["status"], entry["expected_reference_sha256"]), ("reentry_required", None))

    def test_unsupported_provider_and_test_namespace_have_closed_status(self):
        for item, reason in ((self.profile(endpoint="unsupported"), "provider_unsupported"),
                             (self.profile(expected_credential_ref=CredentialRef.new(testing=True)), "test_reference_unsupported")):
            entry = build_inventory((item,)).metadata()["entries"][0]
            self.assertEqual((entry["status"], entry["reason_code"]), ("unsupported", reason))

    def test_duplicate_and_conflicting_profiles_rejected(self):
        first = self.profile()
        self.error((first, first), "duplicate_profile")
        for changes in ({"case_id": uuid4()}, {"expected_revision": 3},
                        {"expected_credential_ref": CredentialRef.new()}, {"endpoint": "unsupported"}):
            self.error((first, replace(first, **changes)), "profile_conflict")

    def test_shared_reference_across_profiles_is_conflict(self):
        first = self.profile()
        self.error((first, self.profile(expected_credential_ref=first.expected_credential_ref)), "reference_conflict")

    def test_raw_legacy_secret_ciphertext_path_and_extra_metadata_refused(self):
        marker = "synthetic-private-value"
        for value in ({"api_key": marker}, {"ciphertext": marker}, {"config_path": marker},
                      {"profile_id": str(uuid4()), "credential_ref": marker}, marker, marker.encode()):
            error = self.error((value,))
            self.assertTrue(marker not in str(error))
        for value in (marker, marker.encode(), {"ciphertext": marker}):
            self.error((self.profile(expected_credential_ref=value),))
        for endpoint in ("https://unknown.invalid", "/configured/private/path", ENDPOINT + "?key=" + marker):
            self.error((self.profile(endpoint=endpoint),))

    def test_strict_uuid_revision_container_and_version(self):
        self.error([self.profile()])
        self.error((self.profile(profile_id=UUID(int=0)),))
        self.error((self.profile(case_id=str(uuid4())),))
        for revision in (False, True, 0, -1, 2147483647, "2"):
            self.error((self.profile(expected_revision=revision),))
        for version in (True, 0, 2, "1"):
            self.error((), "invalid_version", schema_version=version)

    def test_bounded_maximum_and_empty_inventory(self):
        self.assertEqual(build_inventory(()).metadata()["entries"], [])
        profiles = tuple(self.profile(expected_credential_ref=None) for _ in range(MAX_PROFILES))
        self.assertEqual(len(build_inventory(profiles).metadata()["entries"]), MAX_PROFILES)
        self.error(profiles + (self.profile(),), "profile_limit")

    def test_output_order_is_deterministic_and_returns_fresh_metadata(self):
        profiles = (self.profile(), self.profile(), self.profile())
        inventory = build_inventory(profiles)
        self.assertEqual(inventory.metadata(), build_inventory(tuple(reversed(profiles))).metadata())
        metadata = inventory.metadata()
        metadata["entries"][0]["status"] = "configured"
        self.assertTrue(all(row["status"] == "reentry_required" for row in inventory.metadata()["entries"]))

    def test_mutated_caller_reference_does_not_change_inventory(self):
        profile = self.profile()
        inventory = build_inventory((profile,))
        before = inventory.metadata()
        object.__setattr__(profile.expected_credential_ref, "value", "synthetic-invalid-ref")
        self.assertEqual(inventory.metadata(), before)

    def test_malformed_frozen_reference_and_output_mutation_fail_safely(self):
        ref = CredentialRef.new()
        object.__setattr__(ref, "value", "synthetic-invalid-ref")
        self.error((self.profile(expected_credential_ref=ref),))
        inventory = build_inventory((self.profile(),))
        object.__setattr__(inventory, "schema_version", True)
        with self.assertRaises(ReentryInventoryError):
            inventory.metadata()

    def test_no_ref_creation_store_config_input_or_enrollment(self):
        profile = self.profile()
        with patch("adapters.secrets.store.CredentialRef.new", side_effect=AssertionError("No new target")), \
             patch("adapters.secrets.windows.WindowsSecretStore", side_effect=AssertionError("No OS store")), \
             patch("pathlib.Path.read_text", side_effect=AssertionError("No config")), \
             patch("getpass.getpass", side_effect=AssertionError("No input")), \
             patch("adapters.secrets.enrollment.enroll_new", side_effect=AssertionError("No enrollment")):
            self.assertEqual(build_inventory((profile,)).metadata()["entries"][0]["status"], "reentry_required")


if __name__ == "__main__":
    unittest.main(verbosity=2)
