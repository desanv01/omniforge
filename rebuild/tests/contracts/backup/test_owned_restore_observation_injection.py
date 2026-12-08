import hashlib
import io
import json
import sys
import unittest
from contextlib import contextmanager, nullcontext, redirect_stderr, redirect_stdout
from dataclasses import replace
from pathlib import PurePosixPath
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, patch
from uuid import UUID

from infra.backup import restore_preservation as preservation
from tests.integration.core import restore_preservation_observation as observation
from tests.integration.operations import backup_restore_fixture as fixture
from tests.integration.operations import run_backup_restore as runner


class _MemoryPath:
    def __init__(self, name, files):
        self.name, self.files = PurePosixPath(name), files

    def __truediv__(self, name):
        return _MemoryPath(self.name / name, self.files)

    @contextmanager
    def open(self, mode):
        if mode == "rb":
            with io.BytesIO(self.files[self.name]) as stream:
                yield stream
        elif mode == "xb":
            if self.name in self.files:
                raise FileExistsError()
            with io.BytesIO() as stream:
                yield stream
                self.files[self.name] = stream.getvalue()
        else:
            raise AssertionError(mode)


class OwnedRestoreObservationInjectionTests(unittest.TestCase):
    def setUp(self):
        self.fixture_id = UUID("91dac825-b732-4d39-809b-96df93677d69")
        self.run_id = self.fixture_id.hex[:16]
        self.plan = fixture.make_plan(self.fixture_id)
        self.names = tuple(f"omniforge_rebuild_backup_{side}_{self.run_id}" for side in ("src", "dst"))
        self.identities = {name: {"database_oid": 100 + i} for i, name in enumerate(self.names)}
        self.events, self.files, self.good_wires = [], {}, []
        self.root = _MemoryPath("/private", self.files)
        self.engines = [Mock(), Mock()]
        self.resources = []
        for i, (side, engine) in enumerate(zip(("source", "target"), self.engines)):
            engine.dispose.side_effect = lambda side=side: self.events.append(("disposed", side))
            engine.pool.checkedout.return_value = 0
            conn = Mock()
            conn.execute.return_value.scalar_one.return_value = 0
            engine.connect.return_value = nullcontext(conn)
            self.resources.append(SimpleNamespace(
                engine=engine, root=SimpleNamespace(path=self.root / side, device=1, inode=i + 1),
                identity=SimpleNamespace(database_name=self.names[i], database_oid=100 + i,
                                         system_identifier="1234"),
            ))
        for _, _, _, content in self.plan.artifacts:
            path = self.root / "source" / "blobs" / hashlib.sha256(content).hexdigest()
            self.files[path.name] = content
        self.before, self.preservation_receipt = object(), object()
        self.legacy_receipt = {"selected_fixture_matches": True}
        self.capture = Mock(side_effect=self._capture)
        self.compare = Mock(side_effect=self._compare)
        self.workspace = MagicMock()
        self.workspace.name = self.workspace.__enter__.return_value = self.root
        verify = fixture.verify_supplied_bundle

        def verify_stream(stream, expected):
            result = verify(stream, expected)
            self.good_wires.append(stream.getvalue())
            return result

        native_limit = SimpleNamespace(
            RLIMIT_FSIZE=1, RLIM_INFINITY=-1, getrlimit=lambda limit: (-1, -1), setrlimit=Mock(),
        )
        self.enterContext(patch.dict(sys.modules, resource=native_limit))
        for name, replacement in (
            ("uuid4", lambda: self.fixture_id), ("sql", Mock()),
            ("socket_identity", lambda container, name, cluster: self.identities[name]),
            ("require_quiescent", self._quiescent),
            ("TemporaryDirectory", lambda **options: self.workspace),
            ("Path", lambda path: path), ("prepare_root", lambda root, side: root / side),
            ("Settings", Mock()), ("engine_for", Mock(side_effect=self.engines)),
            ("pinned_resource", lambda f, engine, settings, expected: self.resources[self.engines.index(engine)]),
            ("migrate_source", Mock()), ("postgres", self._postgres),
            ("write_bundle", self._write_bundle),
        ):
            self.enterContext(patch.object(runner, name, replacement))
        self.enterContext(patch.object(fixture, "seed_source", side_effect=self._seed))
        self.enterContext(patch.object(fixture, "observe", return_value=object()))
        self.enterContext(patch.object(fixture, "negative_reader_checks"))
        self.enterContext(patch.object(fixture, "compare_observations", return_value=self.legacy_receipt))
        self.enterContext(patch.object(fixture, "verify_supplied_bundle", side_effect=verify_stream))
        self.enterContext(patch.object(observation, "capture_source_observation", self.capture))
        self.enterContext(patch.object(observation, "prove_restored_observation", self.compare))
        self.enterContext(patch.object(preservation, "observation_sha256", return_value="1" * 64))

    def _seed(self, source, target, plan):
        self.events.append("seed")
        return object()

    def _capture(self, source, target, *, fixture_id, snapshot_id):
        self.assertEqual((source, target), tuple(self.resources))
        self.assertEqual((fixture_id, snapshot_id), (self.fixture_id, self.run_id))
        self.events.append("before")
        return self.before

    def _compare(self, source, target, *, fixture_id, before, authorization, declaration, bundle_stream):
        self.assertEqual((source, target), tuple(self.resources))
        self.assertEqual(fixture_id, self.fixture_id)
        self.assertIs(before, self.before)
        self.assertEqual(authorization.source, observation._identity(source))
        self.assertEqual(authorization.destination, observation._identity(target))
        self.assertEqual(authorization.source_observation_sha256, "1" * 64)
        self.assertEqual(declaration.manifest_sha256, authorization.manifest_sha256)
        self.assertEqual((declaration.snapshot_id, declaration.backup_id), (self.run_id, self.run_id))
        self.assertEqual(bundle_stream.read(), self.good_wires[0])
        self.assertEqual(hashlib.sha256(self.good_wires[0]).hexdigest(), authorization.bundle_sha256)
        for _, _, _, content in self.plan.artifacts:
            path = target.root.path / "blobs" / hashlib.sha256(content).hexdigest()
            self.assertEqual(self.files[path.name], content)
        self.events.append("after")
        return self.preservation_receipt

    def _postgres(self, container, tool, database, stage, *options, stdin=None, stdout=None):
        self.events.append(stage)
        if tool == "pg_dump":
            stdout.write(b"PGDMP-inert")
        else:
            self.assertEqual(tool, "pg_restore")
            self.assertEqual(stdin.read(), b"PGDMP-inert")

    def _write_bundle(self, declaration, streams, sink):
        receipt = runner.manifest.verify_streams(declaration, streams)
        header = {"schema_version": 1, "kind": "backup_integrity_bundle",
                  "manifest": declaration.metadata()}
        wire = json.dumps(header, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"
        indexed = {stream.member_id: stream for stream in streams}
        wire += b"".join(b"".join(indexed[member.member_id].chunks) for member in declaration.members)
        sink.write(wire)
        self.events.append("wire")
        return receipt

    def _quiescent(self, container, name):
        self.events.append(("quiescent", name))

    def _run(self, **options):
        return runner.prove(self.root, Mock(), "synthetic", "1234", **options)

    def test_default_keeps_the_legacy_receipt_and_settlement(self):
        self.assertIs(self._run(), self.legacy_receipt)
        self.capture.assert_not_called()
        self.compare.assert_not_called()
        self.assertEqual(self.events[-2:], [("quiescent", name) for name in self.names])

    def test_opt_in_uses_owner_wire_and_orders_both_observations(self):
        result = self._run(observe_preservation=True)
        self.assertIs(result["fixture"], self.legacy_receipt)
        self.assertIs(result["preservation"], self.preservation_receipt)
        self.assertEqual(self.events, [
            "seed", "before", ("disposed", "source"), ("quiescent", self.names[0]), "dump",
            "wire", ("disposed", "target"), ("quiescent", self.names[1]), "restore", "after",
            ("disposed", "target"), ("disposed", "source"),
            ("quiescent", self.names[0]), ("quiescent", self.names[1]),
        ])
        self.assertEqual(len(self.good_wires), 1)

    def test_failed_capture_prevents_dump_and_preserves_primary_error(self):
        pending = fixture.FixtureError("capture_refused")
        self.capture.side_effect = pending
        with patch.object(runner, "require_quiescent", side_effect=runner.ProofError("quiescence")) as quiescent:
            with self.assertRaises(fixture.FixtureError) as caught:
                self._run(observe_preservation=True)
        self.assertIs(caught.exception, pending)
        self.assertEqual(quiescent.call_count, 2)
        self.assertEqual(self.events, ["seed", ("disposed", "target"), ("disposed", "source")])
        self.compare.assert_not_called()

    def test_receipt_mismatch_prevents_existing_restore_and_new_observation(self):
        with patch.object(fixture, "verify_supplied_bundle", return_value={"verified_members": 0}):
            with self.assertRaisesRegex(runner.ProofError, "^bundle_receipt$"):
                self._run(observe_preservation=True)
        self.assertNotIn("restore", self.events)
        self.compare.assert_not_called()

    def test_opt_in_does_not_supersede_the_owner_pool_check(self):
        def report_with_checkout(*args, **kwargs):
            self.engines[1].pool.checkedout.return_value = 1
            return self.preservation_receipt

        self.compare.side_effect = report_with_checkout
        with self.assertRaisesRegex(runner.ProofError, "^connection_settlement$"):
            self._run(observe_preservation=True)
        self.assertEqual(self.events[-2:], [("quiescent", name) for name in self.names])

    def test_first_final_quiescence_failure_still_checks_the_other_backend(self):
        first = runner.ProofError("first final check")
        second = runner.ProofError("second private failure")

        def final_checks(container, name):
            self._quiescent(container, name)
            if "after" in self.events:
                raise first if name == self.names[0] else second

        with patch.object(runner, "require_quiescent", side_effect=final_checks):
            with self.assertRaises(runner.ProofError) as caught:
                self._run(observe_preservation=True)
        self.assertIs(caught.exception, first)
        self.assertEqual(self.events[-2:], [("quiescent", name) for name in self.names])
        self.assertEqual(first.__notes__, ["Synthetic backup/restore final quiescence could not be verified"])
        self.workspace.cleanup.assert_called_once()

    def test_work_cancellation_still_disposes_both_and_checks_both_backends(self):
        cancellation = KeyboardInterrupt()
        self.capture.side_effect = cancellation
        with self.assertRaises(KeyboardInterrupt) as caught:
            self._run(observe_preservation=True)
        self.assertIs(caught.exception, cancellation)
        self.assertEqual(self.events, [
            "seed", ("disposed", "target"), ("disposed", "source"),
            ("quiescent", self.names[0]), ("quiescent", self.names[1]),
        ])
        self.workspace.cleanup.assert_called_once()

    def test_work_error_remains_primary_after_both_disposal_failures(self):
        failure = fixture.FixtureError("capture_refused")
        self.capture.side_effect = failure
        self.engines[0].dispose.side_effect = OSError("/private/source")
        self.engines[1].dispose.side_effect = KeyboardInterrupt()
        with self.assertRaises(fixture.FixtureError) as caught:
            self._run(observe_preservation=True)
        self.assertIs(caught.exception, failure)
        for engine in self.engines:
            engine.dispose.assert_called_once()
        self.assertEqual(self.events[-2:], [("quiescent", name) for name in self.names])
        self.assertEqual(failure.__notes__, ["Synthetic backup/restore engine disposal failed"] * 2)
        self.workspace.cleanup.assert_called_once()


class _HostedPath(PurePosixPath):
    def resolve(self, *, strict):
        return self

    def read_text(self, *, encoding):
        return '{"database_url": "synthetic-fixture", "artifact_root": "artifacts"}'


class OwnedRestoreObservationHostedEntryTests(unittest.TestCase):
    def setUp(self):
        self.flag = "--observe-preservation"
        self.legacy_line = "Synthetic backup/restore proof passed: 1 database, 2 exact artifacts, corrupt bundle refused"
        self.receipt = preservation.PreservationReceipt(
            1, "1" * 64, "2" * 64, "3" * 64, "4" * 64, tuple(sorted(fixture.COUNTS)), 2,
        )
        self.result = {"fixture": {"unprinted": "/private/fixture"}, "preservation": self.receipt}
        self.root = "/owned-temp/omniforge-core-ci-fixture"
        self.container = "a" * 64
        self.env = {
            "GITHUB_ACTIONS": "true", "GITHUB_JOB": "postgres-core", "RUNNER_TEMP": "/owned-temp",
            "GITHUB_WORKSPACE": "/checkout", "OMNIFORGE_CI_ROOT": self.root,
            "OMNIFORGE_CONFIG": self.root + "/config.json", "OMNIFORGE_BACKUP_POSTGRES": self.container,
        }
        self.settings = SimpleNamespace(artifact_root=_HostedPath(self.root) / "artifacts",
                                        database_url="inert-fixture")
        self.url = SimpleNamespace(drivername="postgresql+psycopg", host="127.0.0.1", port=5432,
                                   username=runner.USER, database=runner.DATABASE,
                                   password="ephemeral-ci-only", query={})
        self.prove = Mock(return_value=self.result)
        self.probe = Mock(return_value=("true " + runner.IMAGE + "\n").encode("ascii"))
        self.cluster = Mock(return_value="1234")
        self.path = Mock(side_effect=_HostedPath)

    def _main(self, argv, *, environment=None, platform="linux"):
        out, err = io.StringIO(), io.StringIO()
        env = self.env if environment is None else environment
        with (
            patch.dict(runner.os.environ, env, clear=True),
            patch.object(runner.sys, "platform", platform),
            patch.object(runner.sys, "argv", ["run_backup_restore", *argv]),
            patch.object(runner, "Path", self.path),
            patch.object(runner.Settings, "from_env", return_value=self.settings),
            patch.object(runner, "make_url", return_value=self.url),
            patch.object(runner, "run_command", self.probe),
            patch.object(runner, "prove_same_cluster", self.cluster),
            patch.object(runner, "prove", self.prove),
            redirect_stdout(out),
            redirect_stderr(err),
        ):
            status = runner.main()
        return status, out.getvalue(), err.getvalue()

    def test_default_keeps_exact_legacy_output_and_call(self):
        self.assertEqual(self._main([]), (0, self.legacy_line + "\n", ""))
        self.prove.assert_called_once_with(_HostedPath(self.root), self.url, self.container, "1234")

    def test_exact_flag_keeps_the_host_probes_and_emits_only_fixed_metadata(self):
        status, output, error = self._main([self.flag])
        self.assertEqual((status, error), (0, ""))
        first, line = output.splitlines()
        self.assertEqual(first, self.legacy_line)
        self.assertLessEqual(len(line.encode("ascii")) + 1, runner.MAX_OBSERVATION_OUTPUT)
        self.assertEqual(json.loads(line), {
            "proof": "synthetic_restore_preservation", "schema_version": 1,
            "owner_settlement": "verified", "counts": dict(fixture.COUNTS), "verified_associations": 2,
            "manifest_sha256": "1" * 64, "bundle_sha256": "2" * 64,
            "source_observation_sha256": "3" * 64, "destination_observation_sha256": "4" * 64,
        })
        self.probe.assert_called_once_with(
            [*runner.DOCKER, "inspect", "--format", "{{.State.Running}} {{.Config.Image}}", self.container],
            "container_identity",
        )
        self.cluster.assert_called_once_with(self.settings, self.container)
        self.prove.assert_called_once_with(_HostedPath(self.root), self.url, self.container, "1234",
                                           observe_preservation=True)

    def test_invalid_args_and_other_environments_refuse_before_probing(self):
        cases = [
            (["--observe-preservation=yes"], self.env, "linux"),
            ([self.flag, self.flag], self.env, "linux"),
            ([self.flag, "--extra"], self.env, "linux"),
            (["--", self.flag], self.env, "linux"),
            ([self.flag], self.env | {"GITHUB_JOB": "other"}, "linux"),
            ([self.flag], self.env | {"GITHUB_ACTIONS": "True"}, "linux"),
            ([self.flag], self.env, "win32"),
        ]
        for argv, env, platform in cases:
            with self.subTest(argv=argv, platform=platform):
                status, output, error = self._main(argv, environment=env, platform=platform)
                self.assertEqual((status, output), (1, ""))
                self.assertIn("refused", error)
        self.path.assert_not_called()
        self.probe.assert_not_called()
        self.cluster.assert_not_called()
        self.prove.assert_not_called()

    def test_legacy_environment_call_still_rejects_added_arguments(self):
        with (
            patch.dict(runner.os.environ, self.env, clear=True),
            patch.object(runner.sys, "platform", "linux"),
            patch.object(runner.sys, "argv", ["another_proof", self.flag]),
            patch.object(runner, "Path", self.path),
        ):
            with self.assertRaisesRegex(runner.ProofError, "^environment$"):
                runner.ci_environment()
        self.path.assert_not_called()

    def test_failure_and_invalid_metadata_never_emit_positive_or_private_output(self):
        for receipt in (replace(self.receipt, manifest_sha256="/private/original"),
                        replace(self.receipt, counts=(("artifact-private-id", 2),)),
                        replace(self.receipt, verified_associations=True)):
            self.prove.return_value = self.result | {"preservation": receipt}
            self.assertEqual(self._main([self.flag]),
                             (1, "", "Synthetic backup/restore preservation proof refused\n"))
        self.prove.side_effect = runner.ProofError("/private/owner raw error")
        self.assertEqual(self._main([self.flag]),
                         (1, "", "Synthetic backup/restore preservation proof refused\n"))
        self.prove.side_effect = OSError("/private/bundle")
        self.assertEqual(self._main([self.flag]), (1, "", "Synthetic backup/restore proof failed\n"))
