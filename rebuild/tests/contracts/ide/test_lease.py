"""Offline supplied-scope matching, never IDE/materialization/runtime proof."""
from dataclasses import FrozenInstanceError, replace
import hashlib
import traceback
import unittest
from unittest.mock import patch
from uuid import UUID

from packages.contracts.evidence.models import Provenance
from packages.contracts.source import snapshot as source
from packages.contracts.ide import lease as ide


def uid(n):
    return UUID(int=n)


def fixture(files=(("sample.md", b"alpha\nbeta\ngamma\n"),)):
    request = source.SourceTreeRequest(Provenance(source_system="synthetic", source_entity="source_tree",
        source_id="ide-fixture", migration_version="v1"), tuple(source.SourceFileInput(path, body,
        hashlib.sha256(body).hexdigest(), len(body)) for path, body in files))
    snapshot = source.build_source_snapshot(request)
    scope = ide.Scope(uid(1), uid(2), uid(3), uid(4), uid(5), 7, 11)
    engine = ide.ArtifactPin("coder/code-server", "4.146.0", "a" * 64)
    extension = ide.ArtifactPin("ms-vscode.mock-debug", "0.52.0", "b" * 64)
    manifest = ide.Manifest(ide.PROFILE, engine, extension, "c" * 64, snapshot.id,
        snapshot.snapshot_sha256, snapshot.tree_sha256,
        tuple(ide.Member(row.path, row.sha256, row.bytes, row.executable) for row in snapshot.files))
    value = ide.Lease(uid(6), scope, manifest, ide.OPERATIONS, 1000, 1900)
    expected = ide.Expectation(uid(6), scope, engine, extension, "c" * 64, snapshot.id,
        snapshot.snapshot_sha256, snapshot.tree_sha256, ide.OPERATIONS, 1000, 1900)
    return value, expected, request


class IdeLeaseTests(unittest.TestCase):
    def refuses(self, value, expected, request, code=None, now=1000):
        with self.assertRaises(ide.IdeLeaseError) as caught:
            ide.admit_ide_lease(value, expected=expected, source_request=request, now=now)
        if code:
            self.assertEqual(caught.exception.code, code)
        self.assertEqual(str(caught.exception), ide.MESSAGES[caught.exception.code])
        self.assertTrue(caught.exception.__suppress_context__)
        self.assertIsNone(caught.exception.__context__)
        self.assertNotIn("PRIVATE_", "".join(traceback.format_exception(caught.exception)))

    def test_detached_immutable_exact_decision_without_io_or_execution(self):
        value, expected, request = fixture()
        before = source.build_source_snapshot(request).metadata()
        with patch("builtins.open", side_effect=AssertionError("PRIVATE_IO")), \
             patch("os.open", side_effect=AssertionError("PRIVATE_IO")), \
             patch("socket.socket", side_effect=AssertionError("PRIVATE_NETWORK")), \
             patch("subprocess.Popen", side_effect=AssertionError("PRIVATE_EXEC")):
            admitted = ide.admit_ide_lease(value, expected=expected, source_request=request, now=1000)
        self.assertEqual(admitted.lease, value)
        self.assertIsNot(admitted.lease, value)
        self.assertIsNot(admitted.lease.scope, value.scope)
        self.assertEqual(admitted.authority, "supplied_expectation_match_only")
        self.assertEqual(len(admitted.decision_sha256), 64)
        self.assertEqual(before, source.build_source_snapshot(request).metadata())
        self.assertNotIn("alpha", repr(admitted))
        with self.assertRaises(FrozenInstanceError):
            admitted.lease.expires_at = 9999
        object.__setattr__(value.scope, "stage_id", uid(99))
        object.__setattr__(value.manifest.engine, "sha256", "d" * 64)
        self.assertEqual(admitted.lease.scope.stage_id, uid(5))
        self.assertEqual(admitted.lease.manifest.engine.sha256, "a" * 64)

    def test_independent_principal_tenant_case_workspace_stage_and_authority(self):
        value, expected, request = fixture()
        for name in ("principal_id", "tenant_id", "case_id", "workspace_id", "stage_id"):
            self.refuses(replace(value, scope=replace(value.scope, **{name: uid(88)})), expected, request, "scope_mismatch")
        for name in ("grant_revision", "authority_version"):
            self.refuses(replace(value, scope=replace(value.scope, **{name: 99})), expected, request, "scope_mismatch")
            self.refuses(replace(value, scope=replace(value.scope, **{name: True})), expected, request, "invalid_scope")
        self.refuses(replace(value, lease_id=uid(50)), expected, request, "scope_mismatch")
        self.refuses(replace(value, scope=replace(value.scope, case_id=UUID(int=0))), expected, request, "invalid_scope")

    def test_pins_and_source_identity_cannot_be_derived_from_untrusted_lease(self):
        value, expected, request = fixture()
        for name in ("engine", "extension"):
            pin = replace(getattr(value.manifest, name), sha256="d" * 64)
            self.refuses(replace(value, manifest=replace(value.manifest, **{name: pin})), expected, request, "identity_mismatch")
        self.refuses(replace(value, manifest=replace(value.manifest, debug_config_sha256="e" * 64)), expected, request, "identity_mismatch")
        self.refuses(replace(value, manifest=replace(value.manifest, engine=replace(value.manifest.engine, name="PRIVATE_unknown"))), expected, request, "invalid_identity")
        for name, replacement in (("source_snapshot_id", uid(999)), ("source_snapshot_sha256", "d" * 64), ("source_tree_sha256", "e" * 64)):
            self.refuses(replace(value, manifest=replace(value.manifest, **{name: replacement})), expected, request, "source_mismatch")
        different, _, changed_request = fixture((("sample.md", b"other"),))
        self.refuses(different, expected, changed_request, "source_mismatch")
        self.refuses(value, expected, changed_request, "source_mismatch")

    def test_only_explicit_fixed_operations_and_no_open_inputs(self):
        value, expected, request = fixture()
        for operations in (("terminal", "stop"), ("attach", "stop"), ("command", "stop"),
                           ("env", "stop"), ("https://PRIVATE_host", "stop"), ("open", "open", "stop"),
                           ("stop", "open"), (), ["open", "stop"], (True, "stop")):
            self.refuses(replace(value, operations=operations), expected, request, "invalid_operations")
        subset = ("open", "stop")
        self.refuses(replace(value, operations=subset), expected, request, "invalid_operations")
        admitted = ide.admit_ide_lease(replace(value, operations=subset), expected=replace(expected, operations=subset), source_request=request, now=1000)
        self.assertEqual(admitted.lease.operations, subset)
        self.refuses({"lease": value, "commands": ["PRIVATE_shell"], "env": {}, "url": "PRIVATE_url"}, expected, request, "invalid_record")
        with self.assertRaises(TypeError):
            ide.admit_ide_lease(value, source_request=request, now=1000)

    def test_explicit_time_finite_expiry_and_stale_boundaries(self):
        value, expected, request = fixture()
        for now in (999, 1900, 2000):
            self.refuses(value, expected, request, "stale_lease", now=now)
        for now in (True, None, 1000.0, -1):
            self.refuses(value, expected, request, "invalid_time", now=now)
        self.assertEqual(ide.admit_ide_lease(value, expected=expected, source_request=request, now=1899).checked_at, 1899)
        for interval in ((1000, 1000), (1000, 1901), (True, 1800), (1001, 1900)):
            self.refuses(replace(value, issued_at=interval[0], expires_at=interval[1]), expected, request, "invalid_time")

    def test_public_source_admission_rejects_unsafe_collision_and_tampered_bytes(self):
        value, expected, request = fixture()
        for path in ("../PRIVATE_outside", "/absolute", "C:/PRIVATE_root", "a\\b", "a/../b", ".git/config"):
            member = replace(request.files[0], path=path)
            self.refuses(value, expected, replace(request, files=(member,)), "invalid_source")
        member = request.files[0]
        for members in ((member, member), (member, replace(member, path="SAMPLE.md")),
                        (replace(member, kind="symlink"),), (replace(member, content=b"PRIVATE_changed"),),
                        (replace(member, expected_sha256="0" * 64),), (), (member,) * 65):
            self.refuses(value, expected, replace(request, files=members))
        forged = replace(member)
        object.__setattr__(forged, "command", "PRIVATE_unrequested")
        self.refuses(value, expected, replace(request, files=(forged,)), "invalid_source")

    def test_manifest_member_mismatch_forged_records_and_fixed_error_redaction(self):
        value, expected, request = fixture()
        member = value.manifest.members[0]
        for changed in (replace(member, path="other.md"), replace(member, sha256="d" * 64),
                        replace(member, bytes=True), replace(member, executable=1)):
            self.refuses(replace(value, manifest=replace(value.manifest, members=(changed,))), expected, request, "invalid_source")
        self.refuses(object.__new__(ide.Lease), expected, request, "invalid_record")
        class Sublease(ide.Lease):
            pass
        self.refuses(Sublease(value.lease_id, value.scope, value.manifest, value.operations, value.issued_at, value.expires_at), expected, request, "invalid_record")
        with patch.object(source, "build_source_snapshot", side_effect=RuntimeError("PRIVATE_dependency")):
            self.refuses(value, expected, request, "invalid_source")

    def test_fixed_source_bounds_and_deterministic_order_without_body_disclosure(self):
        files = tuple((f"file-{n:02d}.md", b"") for n in range(64))
        value, expected, request = fixture(files)
        a = ide.admit_ide_lease(value, expected=expected, source_request=request, now=1000)
        b = ide.admit_ide_lease(value, expected=expected, source_request=replace(request, files=tuple(reversed(request.files))), now=1000)
        self.assertEqual(a, b)
        self.assertEqual(len(a.lease.manifest.members), 64)
        self.refuses(replace(value, manifest=replace(value.manifest, members=tuple(reversed(value.manifest.members)))), expected, request, "invalid_source")

    def test_source_request_and_member_reject_hostile_dict_without_hooks(self):
        touched = []

        class HostileDict(dict):
            def hook(self, *args):
                touched.append("PRIVATE_mapping_hook")
                raise AssertionError("PRIVATE_mapping_hook")
            __iter__ = __len__ = __getitem__ = keys = items = copy = hook

        value, expected, request = fixture()
        for target in ("request", "member"):
            forged = replace(request) if target == "request" else replace(request.files[0])
            mapping = HostileDict(vars(forged))
            object.__setattr__(forged, "__dict__", mapping)
            supplied = forged if target == "request" else replace(request, files=(forged,))
            with patch.object(source, "build_source_snapshot") as builder:
                self.refuses(value, expected, supplied, "invalid_source")
                builder.assert_not_called()
            self.assertEqual(touched, [])

    def test_source_request_and_member_bound_extras_and_require_builtin_keys(self):
        touched = []

        class HostileKey(str):
            __hash__ = str.__hash__
            def __eq__(self, other):
                touched.append("PRIVATE_key_hook")
                raise AssertionError("PRIVATE_key_hook")

        value, expected, request = fixture()
        for target, replaced_key in (("request", "provenance"), ("member", "path")):
            for bad_key in ("PRIVATE_extra", HostileKey(replaced_key)):
                forged = replace(request) if target == "request" else replace(request.files[0])
                mapping = dict(vars(forged))
                if type(bad_key) is not str:
                    original = mapping.pop(replaced_key)
                    mapping[bad_key] = original
                else:
                    mapping[bad_key] = object()
                object.__setattr__(forged, "__dict__", mapping)
                supplied = forged if target == "request" else replace(request, files=(forged,))
                with patch.object(source, "build_source_snapshot") as builder:
                    self.refuses(value, expected, supplied, "invalid_source")
                    builder.assert_not_called()
                self.assertEqual(touched, [])


if __name__ == "__main__":
    unittest.main()
