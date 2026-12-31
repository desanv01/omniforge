from contextlib import contextmanager, nullcontext, redirect_stderr, redirect_stdout
from hashlib import sha256
from io import BytesIO, StringIO
from pathlib import Path
import stat
import subprocess
from tempfile import TemporaryDirectory
import threading
import unittest
from unittest.mock import Mock, patch

from infra.core import install_profile as profile, personal, workbench_release as launcher
from services.api.workbench import release


CREATED = dict(Status="created", Running=False, Pid=0, OOMKilled=False, ExitCode=0,
               StartedAt="0001-01-01T00:00:00Z", FinishedAt="0001-01-01T00:00:00Z")
STOPPED = dict(CREATED, Status="exited", StartedAt="2026-12-29T00:00:00Z", FinishedAt="2026-12-29T00:01:00Z")
PRIOR = dict(STOPPED, StartedAt="2026-12-28T00:00:00Z", FinishedAt="2026-12-28T00:01:00Z")
PROBE = dict(Start="2026-12-29T00:00:05Z", End="2026-12-29T00:00:06Z", ExitCode=0)
LIVE = dict(STOPPED, Running=True, Pid=10, Status="running", Health={"Status": "healthy", "Log": [PROBE]})
RECEIPT = dict(installation_id="id", container_id="owned", image_id=profile.IMAGE)


class Start(unittest.TestCase):
    def test_runtime_reader_validates_the_open_file_and_rejects_hidden_code(self):
        with TemporaryDirectory(dir=Path.cwd()) as directory:
            root = Path(directory).resolve()
            core = root / "rebuild"
            folder = core / ".venv" / "Lib" / "site-packages"
            folder.mkdir(parents=True)
            path = folder / "fixture.py"
            path.write_bytes(b"synthetic")
            files = {path.relative_to(root).as_posix(): sha256(b"synthetic").hexdigest()}
            with patch.multiple(launcher, HERE=root, CORE=core, inventory=lambda: files):
                launcher.check_runtime(False)
                for mode, links in [(stat.S_IFREG, 2), (stat.S_IFDIR, 1)]:
                    info = Mock(st_mode=mode, st_nlink=links)
                    with patch.object(launcher.os, "fstat", return_value=info), self.assertRaises(SystemExit):
                        launcher.check_runtime(False)
                with patch.object(launcher.os, "scandir", side_effect=PermissionError), self.assertRaises(OSError):
                    launcher.check_runtime(False)
                (folder / "shadow.PYD").write_bytes(b"extra")
                with self.assertRaises(SystemExit):
                    launcher.check_runtime(False)

    def test_interrupted_engine_check_joins_started_imports_without_entering_profile(self):
        from infra.core import personal_rehearsal, workbench_backup, workbench_desktop
        entered, release_import, done = threading.Event(), threading.Event(), threading.Event()
        def load():
            entered.set()
            release_import.wait(5)
            done.set()
            raise profile.ProfileError("service_modules_unavailable")
        def interrupt(*args, **kwargs):
            self.assertTrue(entered.wait(5))
            release_import.set()
            raise KeyboardInterrupt
        with patch.object(launcher, "_prepare_services", return_value=(personal, workbench_backup, 1)), \
                patch.object(launcher, "_load_services", side_effect=load), \
                patch.object(workbench_desktop, "_Windows") as windows, \
                patch.object(personal_rehearsal, "reserve", side_effect=interrupt), \
                patch.object(workbench_backup, "_profile") as read, \
                patch.object(personal, "main") as run, redirect_stdout(StringIO()):
            windows.return_value.claim.return_value = nullcontext(True)
            with self.assertRaises(KeyboardInterrupt), launcher.ThreadPoolExecutor(max_workers=1) as pool:
                launcher._interactive(Path("synthetic"), Mock(), "browser", pool)
            self.assertTrue(done.is_set())
            read.assert_not_called()
            run.assert_not_called()

    def test_release_load_overlaps_checks_and_joins_before_pairing(self):
        from infra.core import personal_rehearsal, workbench_backup, workbench_desktop
        entered, proceed = threading.Event(), threading.Event()
        def load():
            entered.set()
            if not proceed.wait(5):
                self.fail("waiting for engine checks")
            return 3.25
        def reserve(*args, **kwargs):
            self.assertTrue(entered.wait(5))
            proceed.set()
        ports = Mock()
        ids = dict(core="core", history="history")
        with patch.object(launcher, "_prepare_services", return_value=(personal, workbench_backup, 1.25)) as hold, \
                patch.object(launcher, "_load_services", side_effect=load), \
                patch.object(workbench_desktop, "_Windows") as windows, \
                patch.object(personal_rehearsal, "reserve", side_effect=reserve) as check, \
                patch.object(workbench_backup, "_profile", return_value=ids), \
                patch.object(launcher, "install"), patch.object(launcher, "manifest", return_value={"head": "c"*40}), \
                patch.object(Path, "exists", lambda path: path.name == "synthetic"), \
                patch.object(Path, "is_symlink", return_value=False), patch("sys.argv", ["synthetic"]), \
                patch.object(personal, "main", side_effect=lambda ports: ports.finish_loading()), \
                redirect_stdout(StringIO()) as output, launcher.ThreadPoolExecutor(max_workers=1) as pool:
            windows.return_value.claim.return_value = nullcontext(False)
            with self.assertRaises(profile.ProfileError) as error:
                launcher._interactive(Path("synthetic"), ports, "browser", pool)
            self.assertEqual(error.exception.code, "startup_in_progress")
            check.assert_not_called()
            hold.assert_not_called()
            windows.return_value.claim.return_value = nullcontext(True)
            launcher._interactive(Path("synthetic"), ports, "browser", pool)
            self.assertIn("Service modules loaded in 3.250 s", output.getvalue())
            self.assertIn("Profile modules and offline hold ready in 1.250 s", output.getvalue())

    def test_offline_hold_overlaps_engine_check_and_gates_profile_and_service_imports(self):
        from infra.core import personal_rehearsal, workbench_desktop
        from services.api.review import example
        started, checked = threading.Event(), threading.Event()
        def hold():
            started.set()
            if not checked.wait(5):
                raise AssertionError("engine check did not overlap")
            raise RuntimeError("private details")
        def reserve(*args, **kwargs):
            self.assertTrue(started.wait(5))
            checked.set()
        with patch.object(example, "hold_for_personal_release", side_effect=hold), \
                patch.object(launcher, "_load_services") as load, patch.object(launcher, "install") as install, \
                patch.object(workbench_desktop, "_Windows") as windows, \
                patch.object(personal_rehearsal, "reserve", side_effect=reserve), \
                patch.object(personal, "prepare") as prepare, patch.object(personal, "main") as run, \
                redirect_stdout(StringIO()) as output, launcher.ThreadPoolExecutor(max_workers=1) as pool:
            windows.return_value.claim.return_value = nullcontext(True)
            with self.assertRaises(profile.ProfileError) as failure:
                launcher._interactive(Path("synthetic"), Mock(), "browser", pool)
            self.assertEqual(failure.exception.code, "service_modules_unavailable")
        self.assertNotIn("private details", output.getvalue())
        for operation in (load, install, prepare, run):
            operation.assert_not_called()

    def test_failed_service_import_does_not_provision_first_use(self):
        from infra.core import personal_rehearsal, workbench_desktop
        with patch("services.api.review.example.hold_for_personal_release"), \
                patch.object(launcher, "import_module", side_effect=ImportError("private path")), \
                patch.object(workbench_desktop, "_Windows") as windows, \
                patch.object(personal_rehearsal, "reserve"), patch.object(personal, "preflight"), \
                patch.object(personal, "prepare") as prepare, patch.object(Path, "exists", return_value=False), \
                redirect_stdout(StringIO()), launcher.ThreadPoolExecutor(max_workers=1) as pool:
            windows.return_value.claim.return_value = nullcontext(True)
            with self.assertRaises(profile.ProfileError) as failure:
                launcher._interactive(Path("synthetic"), Mock(), "browser", pool)
            self.assertEqual(failure.exception.code, "service_modules_unavailable")
            prepare.assert_not_called()

    def test_occupied_port_is_rejected_without_adopting_listener(self):
        with patch.object(personal.socket, "socket") as socket, self.assertRaises(profile.ProfileError) as error:
            socket.return_value.__enter__.return_value.bind.side_effect = OSError("occupied")
            personal.preflight(8827)
        self.assertEqual(error.exception.code, "port_unavailable")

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

    def test_browser_exits_if_the_core_stops_serving(self):
        listener = Mock()
        listener.is_serving.side_effect = [True, False]
        server = Mock(started=True, should_exit=False, force_exit=False, servers=[listener])
        go = Mock()
        go.poll.side_effect = [None, None, 0]
        with patch("sys.argv", ["personal", "run-workbench", "synthetic"]), \
                patch.object(personal, "application", return_value=nullcontext((go, server))), \
                patch.object(personal.time, "sleep"), patch.object(personal, "_report") as report, \
                redirect_stdout(StringIO()):
            self.assertEqual(personal.main(ports=Mock()), 1)
        self.assertEqual(listener.is_serving.call_count, 2)
        self.assertIn("browser_service_lost", report.call_args.args[0])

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
                clock = Mock(side_effect=[1, 40 if ready else 41])
                if not code:
                    personal._wait_for_entry(*args, clock=clock)
                    continue
                with self.assertRaises(profile.ProfileError) as failure:
                    personal._wait_for_entry(*args, clock=clock)
                self.assertEqual(failure.exception.code, code)

    def test_late_marker_is_never_ready(self):
        with self.assertRaises(profile.ProfileError) as failure:
            personal._wait_for_entry(Mock(poll=lambda: None), Mock(wait=lambda _: True), Mock(),
                                     clock=Mock(side_effect=[0, 40.01]))
        self.assertEqual(failure.exception.code, "entry_timeout")

    def test_shutdown_does_not_overwrite_primary_failure(self):
        ports = Mock()
        ports.lock.return_value = nullcontext("handle")
        ports.clock.return_value = 0
        ports.docker_call.side_effect = profile.ProfileError("start_unconfirmed")
        output = StringIO()
        with patch.object(profile, "checked", return_value=RECEIPT), \
                patch.object(profile, "owned", side_effect=[CREATED, dict(STOPPED, ExitCode=137)]), \
                redirect_stderr(output), redirect_stdout(output), self.assertRaises(profile.ProfileError) as failure:
            with personal._database(Path("private/core"), "id", ports, report_stop=True):
                self.fail("startup failed")
        self.assertEqual(failure.exception.code, "start_unconfirmed")
        self.assertIn("Core", output.getvalue())
        self.assertIn("stop_unconfirmed", output.getvalue())
        self.assertNotIn("private", output.getvalue())

    def test_current_tcp_probe_required(self):
        receipt = dict(RECEIPT, volume="volume", volume_pin="pin", role="role", database="db")
        config = {"Healthcheck": {"Test": ["CMD-SHELL", "pg_isready"]}}
        with patch.object(profile, "one", return_value={"Config": config}), \
                patch.object(profile, "volume_pin", return_value="pin"), \
                patch.object(profile, "_container_state", return_value=LIVE):
            self.assertIs(profile.owned(None, receipt, None), LIVE)
            with self.assertRaises(profile.ProfileError):
                profile.owned(None, receipt, None, require_tcp_health=True)
            config["Healthcheck"]["Test"][1] = "pg_isready -h 127.0.0.1 -p 5432 -U role -d db"
            self.assertIs(profile.owned(None, receipt, None, require_tcp_health=True), LIVE)
        self.assertTrue(personal._final_health(LIVE))
        for log in ([], [dict(PROBE, ExitCode=1)], [dict(PROBE, Start="2026-12-28T00:00:00Z")]):
            self.assertFalse(personal._final_health(dict(LIVE, Health={"Status": "healthy", "Log": log})))

    def test_replaced_process_is_not_stopped_even_in_owned_container(self):
        ports = Mock()
        ports.clock.return_value = 0
        ports.lock.return_value = nullcontext("handle")
        changed = dict(LIVE, StartedAt="2026-12-29T00:01:00Z")
        with patch.object(profile, "checked", return_value=RECEIPT), \
                patch.object(profile, "owned", side_effect=[PRIOR, LIVE, changed]), \
                patch.object(personal, "_settings"), redirect_stdout(StringIO()), redirect_stderr(StringIO()) as errors, \
                self.assertRaises(profile.ProfileError) as failure:
            with personal._database(Path("history"), "id", ports, report_stop=True):
                pass
        self.assertEqual(failure.exception.code, "store_start_changed")
        self.assertIn("needs inspection", errors.getvalue())
        ports.docker_call.assert_called_once_with(["container", "start", "owned"])

    def test_preflight_and_cleanup_validate_volume_before_reading_container(self):
        receipt = dict(RECEIPT, volume="volume", volume_pin="pin")
        for tcp in (False, True):
            with self.subTest(tcp=tcp), patch.object(profile, "one") as read, \
                    patch.object(profile, "volume_pin", return_value="other"), self.assertRaises(profile.ProfileError):
                profile.owned(None, receipt, None, require_tcp_health=tcp)
            read.assert_called_once_with(None, ["volume", "inspect", "volume"])

    def test_start_inspections_overlap_and_join_on_failure(self):
        receipt = dict(RECEIPT, volume="volume", volume_pin="pin", role="role", database="db")
        for failure in (None, RuntimeError("unavailable"), KeyboardInterrupt()):
            both = threading.Barrier(2, timeout=5)
            settled = threading.Event()
            def read(ports, args):
                if args[0] == "volume":
                    try:
                        both.wait()
                        if failure:
                            raise profile.ProfileError("volume_unavailable")
                        return {}
                    finally:
                        settled.set()
                if not settled.is_set():
                    both.wait()
                if failure:
                    raise failure
                return {"Config": {"Healthcheck": {"Test": ["CMD-SHELL", profile._health_command(receipt)]}}}

            with self.subTest(failure=failure), patch.object(profile, "one", side_effect=read), \
                    patch.object(profile, "volume_pin", return_value="pin"), \
                    patch.object(profile, "_container_state", return_value=LIVE):
                if failure is None:
                    self.assertIs(profile.owned(None, receipt, None, require_tcp_health=True, startup_probe=True), LIVE)
                else:
                    interrupted = isinstance(failure, KeyboardInterrupt)
                    with self.assertRaises(KeyboardInterrupt if interrupted else profile.ProfileError) as fault:
                        profile.owned(None, receipt, None, require_tcp_health=True, startup_probe=True)
                    if not interrupted:
                        self.assertEqual(fault.exception.code, "volume_unavailable")
                self.assertTrue(settled.is_set())

    def test_slow_volume_does_not_reuse_an_earlier_container_generation(self):
        receipt = dict(RECEIPT, volume="volume", volume_pin="pin", role="role", database="db")
        config = {"Healthcheck": {"Test": ["CMD-SHELL", profile._health_command(receipt)]}}
        for completed in (True, False):
            with patch("concurrent.futures.ThreadPoolExecutor") as pool, \
                    patch.object(profile, "one", return_value={"Config": config}), \
                    patch.object(profile, "_container_state", side_effect=[LIVE, dict(LIVE, Pid=42)]), \
                    self.assertRaises(profile.ProfileError) as failure:
                pending = pool.return_value.__enter__.return_value.submit.return_value
                pending.done.return_value = completed
                profile.owned(None, receipt, None, require_tcp_health=True, startup_probe=True)
            pending.result.assert_called_once()
            self.assertEqual(failure.exception.code, "store_start_changed")

    def test_store_poll_cadence_includes_inspection_and_caps_wait_at_deadline(self):
        for cost, expected, expires in ((0.375, 0.625, False), (2, 0.25, False), (89.875, 0.125, True)):
            ports = Mock()
            ports.clock.return_value = 0
            ports.lock.return_value = nullcontext("handle")
            def delay(seconds):
                ports.clock.return_value += seconds
            ports.pause.side_effect = delay
            def observations():
                yield PRIOR
                delay(cost)
                yield dict(LIVE, Health={"Status": "starting"})
                if not expires:
                    yield LIVE
                yield LIVE
                yield STOPPED
            with self.subTest(cost=cost), patch.object(profile, "checked", return_value=RECEIPT), \
                    patch.object(profile, "owned", side_effect=observations()), \
                    patch.object(personal, "_settings"), redirect_stdout(StringIO()) as output:
                with self.assertRaises(profile.ProfileError) if expires else nullcontext() as failure:
                    with personal._database(Path("history"), "id", ports, report_stop=True):
                        self.assertFalse(expires)
                        self.assertIn("2 inspections", output.getvalue())
                if expires:
                    self.assertEqual(failure.exception.code, "store_ready_timeout")
                ports.pause.assert_called_once_with(expected)
                self.assertIn("History shutdown verified", output.getvalue())

    def test_changed_pid_at_cleanup_and_stale_setup_health(self):
        ports = Mock()
        ports.clock.return_value = 0
        ports.lock.return_value = nullcontext("handle")
        stale = dict(LIVE, Health={"Status": "healthy", "Log": [dict(PROBE, Start=PRIOR["StartedAt"])]})
        def observe():
            yield PRIOR
            ports.clock.return_value = 12
            yield stale
            yield LIVE
            yield dict(LIVE, Pid=99)
        with patch.object(profile, "checked", return_value=RECEIPT), \
                patch.object(profile, "owned", side_effect=observe()), patch.object(personal, "_settings"), \
                redirect_stdout(StringIO()) as progress, redirect_stderr(StringIO()), \
                self.assertRaises(profile.ProfileError) as error:
            with personal._database(Path("history"), "id", ports, report_stop=True):
                ports.pause.assert_called_once()
        self.assertIn("waiting for final TCP health (12.0/90 s)", progress.getvalue())
        self.assertEqual(error.exception.code, "store_start_changed")
        ports.docker_call.assert_called_once_with(["container", "start", "owned"])

    def test_cleanup_never_adopts_unconfirmed_start(self):
        for stage in ("start", "first_inspection", "already_exited"):
            with self.subTest(stage=stage):
                ports = Mock()
                ports.clock.return_value = 0
                ports.lock.return_value = nullcontext("handle")
                error = profile.ProfileError("tool_unavailable")
                if stage == "first_inspection":
                    states = [PRIOR, error, LIVE, STOPPED]
                else:
                    ports.docker_call.side_effect = [error, None]
                    states = [PRIOR, STOPPED] if stage == "already_exited" else [PRIOR, LIVE, STOPPED]
                output = StringIO()
                with patch.object(profile, "checked", return_value=RECEIPT), \
                        patch.object(profile, "owned", side_effect=states) as inspect, \
                        redirect_stdout(output), redirect_stderr(output), self.assertRaises(profile.ProfileError) as failure:
                    with personal._database(Path("history"), "id", ports, report_stop=True):
                        self.fail("unconfirmed start")
                self.assertIs(failure.exception, error)
                self.assertEqual(inspect.call_count, 3 if stage == "first_inspection" else 2)
                ports.docker_call.assert_called_once_with(["container", "start", "owned"])
                self.assertIn("History shutdown needs inspection (stop_unconfirmed)", output.getvalue())
                self.assertNotIn("shutdown verified", output.getvalue())

    def test_late_successful_start_can_be_settled_but_never_ready(self):
        ports = Mock()
        ports.lock.return_value = nullcontext("handle")
        ports.clock.return_value = 0

        def delayed_start(args):
            ports.clock.return_value = 91

        ports.docker_call.side_effect = delayed_start
        with patch.object(profile, "checked", return_value=RECEIPT), \
                patch.object(profile, "owned", side_effect=[PRIOR, LIVE, LIVE, STOPPED]), \
                redirect_stdout(StringIO()) as output, self.assertRaises(profile.ProfileError) as failure:
            with personal._database(Path("history"), "id", ports, report_stop=True):
                self.fail("late readiness")
        self.assertEqual(failure.exception.code, "store_ready_timeout")
        self.assertIn("History shutdown verified", output.getvalue())
        self.assertEqual([c.args[0] for c in ports.docker_call.call_args_list], [
            ["container", "start", "owned"], ["container", "stop", "--time", "20", "owned"]])

    def test_pair_preflight_duplicate_and_reverse_shutdown(self):
        root = Path("synthetic")
        ids = dict(history="history-id", core="core-id", edition="personal-workbench-v1",
                   principal_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
        ports = Mock(release_identity=None)
        ports.clock.return_value = 0
        locks = set()

        @contextmanager
        def lock(path):
            profile.need(path not in locks, "operation_busy")
            locks.add(path)
            try:
                yield "handle"
            finally:
                locks.remove(path)

        def checked(path, ports, **kwargs):
            return dict(RECEIPT, installation_id=ids[path.name], container_id=path.name)

        ports.lock.side_effect = lock
        server = Mock(started=True, should_exit=False, force_exit=False, servers=[Mock(is_serving=lambda: True)])
        with patch.object(profile, "canonical"), patch.object(profile, "node"), \
                patch.object(profile, "read", return_value=profile.encoded(ids)), \
                patch.object(profile, "checked", side_effect=checked), patch.object(profile, "owned") as owned, \
                patch.object(personal, "preflight"), patch.object(personal, "_settings"), \
                patch("tempfile.TemporaryDirectory", return_value=nullcontext("session")), \
                patch.object(personal, "_serve_core", return_value=nullcontext(server)), \
                patch.object(personal, "_entry", return_value=nullcontext(Mock(poll=lambda: None))) as entry, \
                patch("infra.ide.workbench.shutdown"), redirect_stderr(StringIO()), redirect_stdout(StringIO()):
            owned.return_value = dict(PRIOR, ExitCode=137)
            with self.assertRaises(profile.ProfileError):
                with personal.application(root, ports, 8827, workbench_mode=True):
                    self.fail("unclean Core")
            ports.docker_call.assert_not_called()
            owned.side_effect = [PRIOR, PRIOR, LIVE, PRIOR, LIVE, LIVE, STOPPED, LIVE, STOPPED]
            with personal.application(root, ports, 8827, workbench_mode=True):
                self.assertEqual(locks, {root, root / "history", root / "core"})
                self.assertFalse(entry.call_args.kwargs["first_use"])
                with self.assertRaises(profile.ProfileError) as failure:
                    with personal.application(root, ports, 8827, workbench_mode=True):
                        self.fail("duplicate launch")
                self.assertEqual(failure.exception.code, "operation_busy")
            self.assertFalse(locks)
            entry.assert_called_once()
            self.assertEqual([(c.args[0][1], c.args[0][-1]) for c in ports.docker_call.call_args_list],
                             [("start", "history"), ("start", "core"), ("stop", "core"), ("stop", "history")])
            ports.docker_call.reset_mock()
            owned.side_effect = [PRIOR, PRIOR, LIVE, PRIOR, LIVE, LIVE, STOPPED, LIVE, STOPPED]
            ports.finish_loading.side_effect = profile.ProfileError("service_modules_unavailable")
            with self.assertRaises(profile.ProfileError) as failure, patch.object(personal, "_serve_core") as pair:
                with personal.application(root, ports, 8827, workbench_mode=True):
                    self.fail("failed imports")
            self.assertEqual(failure.exception.code, "service_modules_unavailable")
            self.assertFalse(locks)
            pair.assert_not_called()
            entry.assert_called_once()
            self.assertEqual([(c.args[0][1], c.args[0][-1]) for c in ports.docker_call.call_args_list],
                             [("start", "history"), ("start", "core"), ("stop", "core"), ("stop", "history")])

    def test_store_deadline_counts_inflight_observation_and_stops_once(self):
        for before, elapsed, ready in ((CREATED, 98.2, True), (CREATED, 149.99, True),
                                       (CREATED, 150, False), (CREATED, 150.01, False),
                                       (PRIOR, 89.99, True), (PRIOR, 90, False), (PRIOR, 90.01, False)):
            with self.subTest(before=before["Status"], elapsed=elapsed):
                ports = Mock()
                ports.clock.return_value = 0
                ports.lock.return_value = nullcontext("handle")
                def observations():
                    yield before
                    ports.clock.return_value = elapsed
                    yield LIVE
                    yield LIVE
                    yield STOPPED
                with patch.object(profile, "checked", return_value=RECEIPT), \
                        patch.object(profile, "owned", side_effect=observations()), \
                        patch.object(personal, "_settings", return_value="ready"), redirect_stdout(StringIO()):
                    expected = nullcontext() if ready else self.assertRaises(profile.ProfileError)
                    with expected as error:
                        with personal._database(Path("history"), "id", ports, report_stop=True) as value:
                            self.assertTrue(ready)
                            self.assertEqual(value, "ready")
                    if not ready:
                        self.assertEqual(error.exception.code, "store_ready_timeout")
                    self.assertEqual([c.args[0] for c in ports.docker_call.call_args_list], [
                        ["container", "start", "owned"], ["container", "stop", "--time", "20", "owned"]])

    def test_entry_spawn_counts_against_budget_and_forced_stop_is_visible(self):
        def reader(*, target, name):
            return Mock(start=target, ident=1, is_alive=lambda: False)

        marker = b"OMNIFORGE-WORKBENCH-READY 127.0.0.1:8827\n"
        for first, elapsed, data, failure in (
                (False, 39.99, marker, None), (False, 40, marker, "entry_timeout"),
                (False, 40.01, marker, "entry_timeout"), (True, 40.01, marker, None),
                (True, 89.99, marker, None), (True, 90, marker, "entry_timeout"), (True, 90.01, marker, "entry_timeout"),
                (True, 1, b"x"*512 + marker, "entry_marker_missing")):
            with self.subTest(first=first, elapsed=elapsed), redirect_stdout(StringIO()), \
                    redirect_stderr(StringIO()) as errors, patch.object(profile, "node"), \
                    patch.object(personal, "_child_environment", return_value={}), \
                    patch.object(personal.threading, "Thread", side_effect=reader), \
                    patch.object(subprocess, "CREATE_NO_WINDOW", 0, create=True), \
                    patch.object(subprocess, "Popen") as spawn:
                ports = Mock()
                ports.clock.side_effect = [0, elapsed, elapsed]
                child = spawn.return_value
                child.poll.return_value = None
                child.stdout = BytesIO(data)
                child.wait.side_effect = [subprocess.TimeoutExpired("private", 15), 1] if failure else [0]
                expected = self.assertRaises(profile.ProfileError) if failure else nullcontext()
                with expected as error:
                    with personal._entry(Path("profile"), None, ports, None, 8827, workbench=True, first_use=first):
                        self.assertIsNone(failure)
                if failure:
                    self.assertEqual(error.exception.code, failure)
                    self.assertIn("entry_forced_stop", errors.getvalue())
                    self.assertNotIn("private", errors.getvalue())
                    child.kill.assert_called_once()
                spawn.assert_called_once()
                child.stdin.close.assert_called_once()

    def test_late_first_migration_is_not_retried_or_followed_by_owner_writes(self):
        for elapsed in (90, 90.01):
            engine = Mock()
            engine.connect.return_value = nullcontext(Mock())
            with self.subTest(elapsed=elapsed), redirect_stdout(StringIO()) as output, \
                    patch("sqlalchemy.inspect") as inspect, patch.object(personal.db, "admit_runtime_connection"), \
                    patch.object(personal.migrate, "upgrade") as upgrade, self.assertRaises(profile.ProfileError) as error:
                inspect.return_value.get_table_names.return_value = []
                personal._principal(None, engine, "id", "token", personal.migrate.GROUP5,
                                    clock=Mock(side_effect=[0, elapsed]))
            self.assertEqual(error.exception.code, "migration_over_budget")
            self.assertIn(f"{elapsed:.3f} s", output.getvalue())
            upgrade.assert_called_once()
            engine.begin.assert_not_called()

    def test_only_already_current_workbench_skips_migration(self):
        target = personal.migrate.GROUP5
        for tables, versions, runs, refused in (
                ([], [target], 1, False), (["alembic_version"], [target, target], 0, False),
                (["alembic_version"], ["old"], 0, True), (["alembic_version"], [target, "old"], 0, True)):
            engine, conn = Mock(), Mock()
            engine.connect.return_value = engine.begin.return_value = nullcontext(conn)
            conn.execute.return_value.scalar_one.side_effect = [True, sha256(b"token").hexdigest()]
            with self.subTest(versions=versions), redirect_stdout(StringIO()), patch("sqlalchemy.inspect") as inspect, \
                    patch.object(personal.db, "admit_runtime_connection"), \
                    patch.object(personal.db, "migration_at", side_effect=versions), \
                    patch.object(personal.migrate, "upgrade") as upgrade:
                inspect.return_value.get_table_names.return_value = tables
                with self.assertRaises(profile.ProfileError) if refused else nullcontext():
                    personal._principal(None, engine, "id", "token", target, clock=Mock(side_effect=[0, 89.99]))
                self.assertEqual(upgrade.call_count, runs)
                if refused:
                    conn.execute.assert_not_called()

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
