"""Fake launch factories and normal module-import checks; no server/DB/store."""
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from io import StringIO
import importlib
import logging
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

from infra.core import serve_investigator as launcher
from services.api.settings import Settings


@contextmanager
def fresh_app_module():
    parent = importlib.import_module("services.api")
    absent = object()
    old_module = sys.modules.pop("services.api.app", absent)
    old_attribute = vars(parent).pop("app", absent)
    try:
        yield importlib.import_module("services.api.app")
    finally:
        sys.modules.pop("services.api.app", None)
        vars(parent).pop("app", None)
        if old_module is not absent:
            sys.modules["services.api.app"] = old_module
        if old_attribute is not absent:
            parent.app = old_attribute


class OperatorLaunchTests(unittest.TestCase):
    def setUp(self):
        self.settings = Settings("postgresql+psycopg://synthetic:synthetic@127.0.0.1:5432/omniforge_rebuild_operator_fixture",
                                 Path(Path(__file__).anchor) / "synthetic-operator-no-artifacts")
        self.selection = launcher.OperatorSelection(uuid4(), uuid4(), 3,
            launcher.Budget(calls=2, input_tokens=4096, output_tokens=512, tool_bytes=1024, wall_seconds=10), 8765)
        self.pool = SimpleNamespace(logger=Mock(), checkedout=Mock(return_value=0))
        self.engine = SimpleNamespace(logger=Mock(), pool=self.pool, dispose=Mock(), begin=Mock(), connect=Mock())
        self.originals = self.engine.logger, self.pool.logger
        self.engine_factory = Mock(return_value=self.engine)
        self.store = SimpleNamespace(get=Mock())
        self.transport = SimpleNamespace(complete=Mock())
        self.app_factory = Mock(side_effect=lambda settings, **kw: SimpleNamespace(state=SimpleNamespace(engine=self.engine, settings=settings)))
        self.server = Mock()
    def launch(self, **changes):
        args = dict(app_factory=self.app_factory, engine_factory=self.engine_factory,
                    store_factory=Mock(return_value=self.store), transport_factory=Mock(return_value=self.transport), serve=self.server)
        args.update(changes)
        with patch.object(launcher.sys, "platform", "win32"):
            return launcher.launch(self.settings, self.selection, **args)
    def assert_settled(self):
        self.engine.dispose.assert_called_once()
        self.assertIs(self.engine.logger, self.originals[0])
        self.assertIs(self.pool.logger, self.originals[1])
        self.engine.begin.assert_not_called()
        self.engine.connect.assert_not_called()
        self.store.get.assert_not_called()
        self.transport.complete.assert_not_called()

    def test_normal_factory_only_import_creates_no_settings_environment_or_engine(self):
        with patch.object(Settings, "from_env") as config, patch("services.api.db.engine_for") as factory:
            with fresh_app_module() as api:
                namespace = {}
                exec("from services.api.app import create_app, ErrorEnvelope, Health", namespace)
                self.assertIs(namespace["create_app"], api.create_app)
                self.assertNotIn("app", vars(api))
                with self.assertRaises(AttributeError):
                    getattr(api, "unsupported_attribute")
            config.assert_not_called()
            factory.assert_not_called()

    def test_legacy_explicit_import_and_unchanged_uvicorn_target_cache_one_disabled_app(self):
        from uvicorn.importer import import_from_string
        with patch.object(Settings, "from_env", return_value=self.settings) as config, \
                patch("services.api.db.engine_for", return_value=self.engine) as factory:
            with fresh_app_module() as api:
                namespace = {}
                exec("from services.api.app import app", namespace)
                application = namespace["app"]
                self.assertIs(import_from_string("services.api.app:app"), application)
                self.assertIs(api.app, application)
                self.assertNotIn("/api/v1/cases/{case_id}/investigator/answer", application.openapi()["paths"])
                config.assert_called_once()
                factory.assert_called_once_with(self.settings)
        source = (Path(__file__).resolve().parents[3] / "infra" / "core" / "serve.py").read_text()
        self.assertIn('uvicorn.run("services.api.app:app"', source)
        self.assertIn('access_log=False', source)

    def test_explicit_launch_one_engine_exact_pin_app_and_settlement(self):
        self.launch()
        self.engine_factory.assert_called_once_with(self.settings)
        resolver = self.app_factory.call_args.kwargs["investigator_resolver"]
        self.assertIs(resolver.application_sources().engine, self.engine)
        self.assertEqual(resolver._pin.case_id, self.selection.case_id)
        self.assertEqual(resolver._pin.profile_id, self.selection.profile_id)
        self.assertEqual(resolver._pin.expected_revision, self.selection.profile_revision)
        self.assertEqual(resolver._pin.budget, self.selection.budget)
        self.assertEqual(self.server.call_args.args[1], 8765)
        self.assert_settled()

    def test_factory_and_server_failure_each_settle_once_without_private_errors(self):
        for where in ("factory", "server"):
            with self.subTest(where=where):
                self.engine.dispose.reset_mock()
                if where == "factory":
                    self.app_factory.side_effect = RuntimeError("PRIVATE_OPERATOR_FACTORY")
                else:
                    self.app_factory.side_effect = lambda settings, **kw: SimpleNamespace(state=SimpleNamespace(engine=self.engine, settings=settings))
                    self.server.side_effect = RuntimeError("PRIVATE_OPERATOR_SERVER")
                with self.assertRaises(launcher.LaunchError) as caught:
                    self.launch()
                self.assertNotIn("PRIVATE", str(caught.exception))
                self.assertIsNone(caught.exception.__context__)
                self.assert_settled()

    def test_pool_cleanup_latch_and_cancellation_fixed_after_restoration(self):
        def failed_disposal():
            self.engine.logger.error("PRIVATE_OPERATOR_POOL", exc_info=True)
        self.engine.dispose.side_effect = failed_disposal
        with self.assertRaises(launcher.LaunchError):
            self.launch()
        self.assert_settled()
        self.engine.dispose.reset_mock()
        self.engine.dispose.side_effect = RuntimeError("PRIVATE_OPERATOR_DISPOSE")
        self.server.side_effect = KeyboardInterrupt("PRIVATE_OPERATOR_CANCEL")
        saved = [(logging.getLogger(name), logging.getLogger(name).disabled) for name in ("psycopg", "uvicorn.error")]
        output = StringIO()
        with patch.object(launcher, "main", side_effect=lambda argv: self.launch()), redirect_stdout(output):
            self.assertEqual(launcher._standalone([]), 130)
        self.assertEqual(output.getvalue(), "investigator_operator_cancelled\n")
        self.assert_settled()
        for logger, disabled in saved:
            self.assertIs(logger.disabled, disabled)

    def test_server_settings_are_loopback_one_worker_no_access_logs(self):
        with patch("uvicorn.run") as run:
            application = object()
            launcher.loopback_server(application, 8765)
        self.assertIs(run.call_args.args[0], application)
        self.assertEqual(run.call_args.kwargs["host"], "127.0.0.1")
        self.assertEqual(run.call_args.kwargs["workers"], 1)
        for flag in ("access_log", "proxy_headers", "server_header", "reload"):
            self.assertIs(run.call_args.kwargs[flag], False)
        self.assertIsNone(run.call_args.kwargs["log_config"])

    def test_serve_system_exit_is_fixed_refusal_after_cleanup_and_help_stays_outside(self):
        names = ("psycopg", "sqlalchemy.dialects.postgresql", "uvicorn.error", "uvicorn.access", "uvicorn.asgi")
        saved = [(logging.getLogger(name), logging.getLogger(name).disabled) for name in names]
        for code in (1, 0, "PRIVATE_OPERATOR_STARTUP"):
            with self.subTest(code_type=type(code).__name__):
                self.engine.dispose.reset_mock()
                self.server.side_effect = SystemExit(code)
                output, errors = StringIO(), StringIO()
                with patch.object(launcher, "main", side_effect=lambda argv: self.launch()), \
                        redirect_stdout(output), redirect_stderr(errors):
                    self.assertEqual(launcher._standalone([]), 1)
                self.assertEqual(output.getvalue(), "investigator_operator_refused\n")
                self.assertEqual(errors.getvalue(), "")
                self.assert_settled()
                for logger, disabled in saved:
                    self.assertIs(logger.disabled, disabled)
        self.engine.dispose.reset_mock()
        self.engine.dispose.side_effect = KeyboardInterrupt("PRIVATE_OPERATOR_CLEANUP")
        self.server.side_effect = SystemExit(1)
        output = StringIO()
        with patch.object(launcher, "main", side_effect=lambda argv: self.launch()), redirect_stdout(output):
            self.assertEqual(launcher._standalone([]), 130)
        self.assertEqual(output.getvalue(), "investigator_operator_cancelled\n")
        self.assert_settled()
        output = StringIO()
        with patch.object(Settings, "from_env") as config, redirect_stdout(output):
            with self.assertRaises(SystemExit) as caught:
                launcher._standalone(["--help"])
            self.assertEqual(caught.exception.code, 0)
            config.assert_not_called()
        self.assertIn("--case-id", output.getvalue())
        self.assertNotIn("investigator_operator_refused", output.getvalue())
        for logger, disabled in saved:
            self.assertIs(logger.disabled, disabled)

    def test_deferred_ports_use_only_shipped_store_and_transport_when_called(self):
        store = launcher.DeferredWindowsStore()
        transport = launcher.DeferredDeepSeekTransport()
        with patch("adapters.secrets.windows.WindowsSecretStore") as windows, \
                patch("adapters.models.deepseek.DeepSeekHTTPS") as deepseek:
            windows.assert_not_called()
            deepseek.assert_not_called()
            reference, profile, secret, payload = object(), object(), object(), {}
            store.get(reference)
            windows.assert_called_once_with(mode="desktop")
            windows.return_value.get.assert_called_once_with(reference)
            transport.complete(profile, secret, payload, 3)
            deepseek.assert_called_once_with()
            deepseek.return_value.complete.assert_called_once_with(profile, secret, payload, 3)

    def test_all_selection_fields_required_and_budget_bounded_before_config(self):
        args = ["--case-id", str(self.selection.case_id), "--profile-id", str(self.selection.profile_id),
            "--profile-revision", "3", "--port", "8765", "--calls", "2", "--input-tokens", "4096",
            "--output-tokens", "512", "--wall-seconds", "10", "--tool-bytes", "1024"]
        self.assertEqual(launcher.parse_selection(args), self.selection)
        for invalid in ([], args[:-2], args + ["--credential", "PRIVATE_OPERATOR_TOKEN"],
                        ["--case-id", "PRIVATE_OPERATOR_TOKEN"]):
            output = StringIO()
            with patch.object(Settings, "from_env") as config, redirect_stdout(output):
                self.assertEqual(launcher._standalone(invalid), 1)
                config.assert_not_called()
            self.assertEqual(output.getvalue(), "investigator_operator_refused\n")
        invalid = args.copy()
        invalid[invalid.index("--calls") + 1] = "17"
        with self.assertRaises(launcher.LaunchError):
            launcher.parse_selection(invalid)


if __name__ == "__main__":
    unittest.main()
