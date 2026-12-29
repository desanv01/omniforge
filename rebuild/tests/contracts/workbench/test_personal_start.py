from contextlib import nullcontext, redirect_stdout
from io import StringIO
import unittest
from unittest.mock import Mock, patch

from infra.core import install_profile as profile, personal, workbench_release as launcher
from services.api.workbench import release


class Start(unittest.TestCase):
    def test_start_requires_fresh_or_confirmed_clean_stores(self):
        from infra.core.workbench_update import check_stop
        state = dict(Status="created", Running=False, Pid=0, OOMKilled=False, ExitCode=0,
                     StartedAt="0001-01-01T00:00:00Z", FinishedAt="0001-01-01T00:00:00Z")
        self.assertFalse(check_stop(state, allow_new=True))
        with self.assertRaises(profile.ProfileError):
            check_stop(state)
        state.update(Status="exited", StartedAt="2026-12-29T00:00:00Z", FinishedAt="2026-12-29T00:01:00Z")
        self.assertTrue(check_stop(state, allow_new=True))
        for change in (dict(ExitCode=1), dict(OOMKilled=True), dict(Status="created"),
                       dict(Error="abnormal"), dict(Pid=17), dict(Status="unknown")):
            with self.assertRaises(profile.ProfileError):
                check_stop({**state, **change}, allow_new=True)

    def test_browser_keeps_verified_launcher_context(self):
        ports = Mock(release_identity=("0123456789", "Recovered copy"))
        with patch("sys.argv", ["personal", "run-workbench", "synthetic", "--port", "8827"]), \
                patch.object(personal, "application", return_value=nullcontext((Mock(poll=lambda: 0), None))) as app, \
                patch.object(profile, "WindowsPorts", side_effect=AssertionError), redirect_stdout(StringIO()):
            self.assertEqual(personal.main(ports=ports), 0)
        self.assertIs(app.call_args.args[1], ports)

    def test_readiness_reasons(self):
        for code, status, ready, active in [
                ("entry_early_exit", 1, False, False),
                ("entry_early_exit", 0, True, True),
                ("entry_marker_missing", None, False, False),
                ("entry_timeout", None, False, True),
                (None, None, True, True)]:
            with self.subTest(code=code):
                args = (Mock(poll=lambda: status), Mock(wait=lambda _: ready, is_set=lambda: ready),
                        Mock(is_alive=lambda: active))
                clock = Mock(side_effect=[1, 41])
                if not code:
                    personal._wait_for_entry(*args, clock=clock)
                    continue
                with self.assertRaises(profile.ProfileError) as failure:
                    personal._wait_for_entry(*args, clock=clock)
                self.assertEqual(failure.exception.code, code)

    def test_phases_never_write_private_details(self):
        output = StringIO()
        with redirect_stdout(output), personal._phase("History", nullcontext("private"), enabled=True) as value:
            self.assertEqual(value, "private")
        self.assertIn("History ready", output.getvalue())
        self.assertNotIn("private", output.getvalue())

    def test_copy_identity_uses_installed_stores_and_pinned_build(self):
        ids = {"core": "private-core", "history": "private-history"}
        first = launcher.identity("browser", ids, "a"*40)
        second = launcher.identity("recovery", {**ids, "core": "different"}, "a"*40)
        self.assertEqual(first, launcher.identity("desktop", ids, "a"*40))
        self.assertNotEqual(first[1].split()[-1], second[1].split()[-1])
        self.assertNotIn("private", str(first))
        result = release.project(None, None, None, None, None, second)
        self.assertIn("Recovered copy", result.workspace)
        self.assertTrue(result.edition.endswith("a"*10))
        with self.assertRaises(SystemExit):
            launcher.identity("unknown", ids, "a"*40)
