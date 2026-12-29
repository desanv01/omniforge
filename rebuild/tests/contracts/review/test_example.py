"""No Docker, network or application runtime needed for these contract checks."""
from base64 import b64decode
from contextlib import nullcontext
from io import BytesIO
import json
import subprocess
from unittest import TestCase
from unittest.mock import Mock, patch
from uuid import uuid4

from services.api.errors import Problem
from services.api.review import example as host, example_worker as worker


def request():
    return {"type": "Document", "frameId": "main", "requestId": "r", "wallTime": 12.125,
            "request": {"url": host.URL, "method": "GET"}}


def paused():
    return {**request(), "resourceType": "Document", "networkId": "r", "requestId": "fetch"}


def response():
    return {"type": "Document", "frameId": "main", "requestId": "r",
            "response": {"status": 200, "url": host.URL, "mimeType": "text/html"}}


class EventContract(TestCase):
    def setUp(self):
        self.obs = worker.Observation()
        self.obs.frame = "main"

    def test_only_fixed_document_and_known_byte_sequence(self):
        self.obs.accept("Network.requestWillBeSent", request())
        answer = self.obs.accept("Fetch.requestPaused", paused())
        self.assertEqual(answer["responseCode"], 200)
        self.assertEqual(b64decode(answer["body"]), b"<!doctype html><p>Review ready</p>")
        self.assertEqual(self.obs.browser_time_us, 12125000)
        self.obs.record("fulfilled")
        self.obs.accept("Network.responseReceived", response())
        self.obs.accept("Network.loadingFinished", {"requestId": "r"})
        self.obs.record("body_verified")
        self.assertEqual(self.obs.events, list(host.EVENTS))
        with self.assertRaises(ValueError):
            self.obs.accept("Fetch.requestPaused", paused())

    def test_wrong_origin_method_redirect_body_and_subresource_are_denied(self):
        for change in ({"url": "https://other.invalid/handbook"}, {"url": host.URL + "?x"},
                       {"method": "POST"}, {"urlFragment": "#fragment"}, {"hasPostData": True}):
            item = request()
            item["request"].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.obs.accept("Network.requestWillBeSent", item)
        for change in ({"redirectResponse": {}}, {"type": "Script"}, {"frameId": "other"}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.obs.accept("Network.requestWillBeSent", {**request(), **change})
        self.obs.accept("Network.requestWillBeSent", request())
        for change in ({"redirectedRequestId": "earlier"}, {"resourceType": "Image"},
                       {"networkId": "other"}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.obs.accept("Fetch.requestPaused", {**paused(), **change})

    def test_redirect_cache_remote_response_or_identity_change_refused(self):
        self.obs.accept("Network.requestWillBeSent", request())
        self.obs.accept("Fetch.requestPaused", paused())
        self.obs.record("fulfilled")
        for change in ({"status": 302}, {"fromDiskCache": True}, {"fromServiceWorker": True},
                       {"url": host.URL + "/"}, {"remoteIPAddress": "192.0.2.1"}):
            item = response()
            item["response"].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.obs.accept("Network.responseReceived", item)
        with self.assertRaises(ValueError):
            self.obs.accept("Network.responseReceived", {**response(), "requestId": "other"})

    def test_unplanned_events_fail_closed(self):
        for method in ("Page.frameAttached", "Page.windowOpen", "Target.targetCreated",
                       "Page.downloadWillBegin", "Browser.downloadWillBegin", "Page.navigatedWithinDocument",
                       "Network.webSocketCreated", "Page.frameRequestedNavigation", "Network.loadingFailed"):
            with self.subTest(method=method), self.assertRaises(ValueError):
                self.obs.accept(method, {})
        with self.assertRaises(ValueError):
            self.obs.accept("Page.frameNavigated", {"frame": {"id": "main", "url": "about:blank"}})


def output(**change):
    return json.dumps({"version": host.VERSION, "sha256": host.SHA256,
                       "browser_time_us": 1, "events": list(host.EVENTS), **change}).encode()


class HostContract(TestCase):
    def setUp(self):
        self.enterContext(patch.object(host, "_unsettled", False))
        self.enterContext(patch.object(host, "_probe", (0, False)))

    def test_release_hold_refuses_cached_observe_but_keeps_saved_record_visible(self):
        from services.api.review import contracts, journal
        request = contracts.Work(action="observe", version=2, expected_revision=1, access_revision=uuid4(),
                                 payload={"approval_id": str(uuid4()), "digest": "1" * 64})
        saved = {"id": str(uuid4()), "kind": "browser", "data": {"kind": "example"}}
        links = Mock(revision=1)
        transaction = Mock(side_effect=lambda **kwargs: nullcontext(links))
        with (patch.object(host, "held", return_value=True),
              patch.object(host, "_Docker", side_effect=AssertionError) as docker,
              patch.object(host, "run", side_effect=AssertionError) as run,
              patch.object(journal, "Journal") as constructor,
              patch.object(journal, "visible", return_value=[saved])):
            ledger = constructor.return_value
            ledger.previous.return_value = {"result": {"id": saved["id"]}}
            ledger.respond.side_effect = lambda value: value
            ledger.visible_capacity.return_value = 200, 2
            ledger.activity.return_value = [], None
            with self.assertRaises(Problem) as caught:
                journal.execute(transaction, request, "cached", "fixture", None)
            self.assertEqual(caught.exception.code, "example_unavailable")
            state = request.model_copy(update={"action": "state", "payload": {}})
            result = journal.execute(transaction, state, "read", "fixture", None)
            self.assertFalse(result["example_available"])
            self.assertEqual(result["items"], [dict(saved, seq=1)])
            self.assertNotIn("seq", saved)
            ledger.receipt.assert_not_called()
            docker.assert_not_called()
            run.assert_not_called()

    def test_pins_docker_arguments_and_network_denial(self):
        docker = host._Docker()
        with patch.object(subprocess, "Popen") as launch:
            docker.start("test")
        args = launch.call_args.args[0]
        self.assertEqual(args[-1], host._pins())
        self.assertIn(host.IMAGE, args)
        for flag, value in (("--network", "none"), ("--pull", "never"), ("--user", "65534:65534"),
                            ("--cap-drop", "ALL"), ("--memory", "512m"), ("--pids-limit", "128")):
            self.assertEqual(args[args.index(flag) + 1], value)
        for flag in ("--read-only", "--rm", "no-new-privileges", "seccomp=" + str(host.PROFILE)):
            self.assertIn(flag, args)
        self.assertTrue({"--privileged", "-v", "--mount", "--publish"}.isdisjoint(args))
        profile = json.loads(host.PROFILE.read_text())
        self.assertEqual(profile["defaultAction"], "SCMP_ACT_ERRNO")
        for rule in profile["syscalls"]:
            if rule["action"] == "SCMP_ACT_ALLOW":
                self.assertTrue({"connect", "bind", "mount", "ptrace"}.isdisjoint(rule["names"]))
                if "socket" in rule["names"]:
                    self.assertEqual(rule["args"], [{"index": 0, "value": 1, "op": "SCMP_CMP_EQ"}])

    def test_missing_image_or_changed_script_refuses(self):
        with patch.object(host._Docker, "query", return_value="unrecognized") as inspect:
            self.assertFalse(host.available())
            self.assertFalse(host.available())
            inspect.assert_called_once()
        with patch.object(host, "WORKER_HASH", "0" * 64), self.assertRaises(Problem):
            host._pins()
        with patch.object(host, "PROFILE_HASH", "0" * 64), self.assertRaises(Problem):
            host._pins()

    def test_wrong_version_digest_events_time_and_extra_data_are_not_receipts(self):
        for change in ({"version": "older"}, {"sha256": "0" * 64}, {"browser_time_us": True},
                       {"events": list(reversed(host.EVENTS))}, {"clean": True}, {"body": "extra"}):
            with self.subTest(change=change), self.assertRaises(Problem):
                host._receipt(output(**change), "time", 1)

    def fake_run(self, *, running=False, remaining="", raw=None):
        docker = self.enterContext(patch.object(host, "_Docker")).return_value
        docker.owned.side_effect = ["", remaining]
        proc = docker.start.return_value
        proc.poll.side_effect = [None, 0] if running else [0, 0]
        proc.returncode, proc.stdout, proc.stdin = 0, BytesIO(raw or output()), BytesIO()
        return docker, proc

    def test_clean_only_after_confirmed_removal(self):
        docker, proc = self.fake_run()
        receipt = host.run(uuid4(), lambda: False)
        self.assertTrue(receipt["clean"])
        self.assertEqual(docker.owned.call_args.args, docker.start.call_args.args)
        self.assertTrue(proc.stdin.closed and proc.stdout.closed)

    def test_cancel_before_during_or_after_browser(self):
        with patch.object(host, "_Docker") as client, self.assertRaises(Problem):
            host.run(uuid4(), lambda: True)
        client.assert_not_called()
        for running in (False, True):
            with self.subTest(running=running):
                docker, proc = self.fake_run(running=running)
                with self.assertRaises(Problem) as refused:
                    host.run(uuid4(), Mock(side_effect=[False, False, True]))
                self.assertEqual(refused.exception.code, "example_canceled")
                self.assertEqual(docker.owned.call_count, 2)
                self.assertTrue(proc.stdin.closed and proc.stdout.closed)

    def test_elapsed_or_lost_authority_does_not_release_a_result(self):
        _, proc = self.fake_run()
        with patch.object(host.time, "monotonic", side_effect=[1, 1, 1, 16]), self.assertRaises(Problem) as exc:
            host.run(uuid4(), lambda: False)
        self.assertEqual(exc.exception.code, "example_timeout")
        self.assertTrue(proc.stdout.closed)
        _, proc = self.fake_run(running=True)
        denied = Problem(403, "denied", "forbidden", "Grant expired.")
        with self.assertRaises(Problem) as exc:
            host.run(uuid4(), Mock(side_effect=[False, False, denied]))
        self.assertIs(exc.exception, denied)
        self.assertTrue(proc.stdout.closed)

    def test_unknown_cleanup_blocks_reuse_and_only_own_id_can_be_stopped(self):
        docker, proc = self.fake_run(remaining="still active")
        with self.assertRaises(Problem) as exc:
            host.run(uuid4(), lambda: False)
        self.assertEqual(exc.exception.code, "example_unsettled")
        self.assertFalse(host.available())
        with self.assertRaises(Problem):
            host.run(uuid4(), lambda: False)
        docker.start.assert_called_once()
        self.assertTrue(proc.stdout.closed)

    def test_forced_exit_only_uses_unique_resolved_container_id(self):
        docker, proc = self.fake_run()
        proc.wait.side_effect = [subprocess.TimeoutExpired("docker", 1), 0]
        docker.owned.side_effect = ["", "a" * 64, ""]
        host.run(uuid4(), lambda: False)
        docker.query.assert_called_once_with("rm", "--force", "a" * 64, timeout=1)

    def test_runtime_failure_does_not_disclose_raw_diagnostics(self):
        docker, _ = self.fake_run()
        docker.start.side_effect = RuntimeError("synthetic private text")
        with self.assertRaises(Problem) as exc:
            host.run(uuid4(), lambda: False)
        self.assertEqual(exc.exception.code, "example_unavailable")
        self.assertNotIn("private", exc.exception.message)
