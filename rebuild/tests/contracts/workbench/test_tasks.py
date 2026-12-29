"""Synthetic adapters only. These tests neither open a database nor start a container."""
from contextlib import contextmanager
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from io import BytesIO
import json
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch
from uuid import UUID, uuid4

from services.api.errors import Problem
from services.api.workbench import access, portable, tasks, tasks_runtime as runtime


class TaskServiceTests(TestCase):
    def setUp(self):
        self.clock = datetime(2026, 12, 26, tzinfo=timezone.utc)
        self.scope = access.Scope(uuid4(), uuid4(), uuid4())
        self.links = SimpleNamespace(case_id=uuid4(), owner_id=self.scope.owner, revision=1,
                                     access_revision=uuid4(), conn=Mock())
        self.binding = "1"*64
        self.rows, self.published = {}, []
        self.links.conn.execute.side_effect = self.records
        self.enterContext(patch.object(access, "current", side_effect=lambda *a, **kw: self.scope))
        self.enterContext(patch.object(tasks.db, "lock"))
        self.enterContext(patch.object(tasks._Store, "sql", side_effect=self.sql))
        self.enterContext(patch.object(runtime.example, "_Docker", side_effect=AssertionError("No runtime")))

    @contextmanager
    def tx(self, *, write=False):
        saved = deepcopy((self.rows, self.published))
        try:
            yield self.links
        except BaseException:
            self.rows, self.published = saved
            raise

    def sql(self, statement, **params):
        result = Mock(rowcount=1)
        if "jsonb_exists" in statement:
            match = next((r for r in self.rows.values() if params["op"] in r["operations"]), None)
            result.mappings.return_value.one_or_none.return_value = deepcopy(match)
        elif "SELECT * FROM workbench_tasks" in statement:
            result.mappings.return_value.one_or_none.return_value = deepcopy(self.rows.get(params["id"]))
        elif "clock_timestamp()" in statement:
            result.scalar_one.return_value = self.clock
        elif "COALESCE(max(generation)" in statement:
            result.scalar_one.return_value = len(self.published)
        elif "SELECT count(*) FROM workbench_tasks" in statement:
            result.scalar_one.return_value = len(self.rows)
        elif "SELECT EXISTS" in statement:
            result.scalar_one.return_value = any(r["status"] in tasks._ACTIVE for r in self.rows.values())
        elif statement.startswith(("INSERT", "UPDATE")):
            row = deepcopy(params)
            row.update(events=json.loads(row["events"]), operations=json.loads(row["operations"]))
            self.rows[row["id"]] = row
        else:
            self.fail("Unexpected synthetic query")
        return result

    def publish(self, links, row, operation, request):
        self.assertIs(links, self.links)
        self.assertEqual(len(operation), 64)
        self.assertEqual(len(request), 64)
        tasks.validator(row, {}, None, None, None)
        self.published = portable.build(links.case_id, links.revision, [row])["records"]

    def records(self, statement, params):
        self.assertIn("FROM workbench_records", str(statement))
        self.assertEqual(params["case"], self.links.case_id)
        return [(self.scope.id, self.scope.owner, UUID(item["id"]), item["generation"], item)
                for item in self.published]

    def call(self, action, payload, key="first", *, task_id=None):
        return tasks.execute(self.tx, self.binding, key, action, payload, task_id=task_id, publish=self.publish)

    def plan(self, profile="local", key="preview"):
        return self.call("preview", dict(profile=profile, expected_revision=self.links.revision,
                                         expected_generation=len(self.published)), key)

    def start(self, plan, key="start"):
        return self.call("start", {"id": plan["id"], "approval_digest": plan["approval_digest"]}, key)

    def test_lost_response_and_v5_result_are_single_use(self):
        plan = self.plan()
        self.assertEqual(plan, self.plan())
        result = self.start(plan)
        self.assertEqual(result, self.start(plan))
        self.assertEqual(result, self.call("status", {}, None, task_id=UUID(plan["id"])))
        self.assertEqual(result["events"], ["planned", "registered", "leased", "running", "settled", "completed"])
        self.assertEqual(len(self.published), 1)
        self.assertEqual(result["result"]["proof"], "local_fixed")
        with self.assertRaises(Problem):
            self.start(plan, "second")
        with self.assertRaises(Problem):
            self.plan("simulated")
        case = SimpleNamespace(id=self.links.case_id, revision=1, created_at=self.clock)
        pkg = SimpleNamespace(snapshot=SimpleNamespace(case=case))

        def check(row):
            doc = portable.build(case.id, 1, [row])
            return portable.validate(doc, pkg, {}, {}, validators={"task_receipt": tasks.validator})

        original = {k: v for k, v in self.published[0].items() if k != "sha256"}
        self.assertEqual(check(original)["generation"], 1)
        for change in (dict(proof="simulated_peer"), dict(task_id=str(uuid4())), dict(sha256="0"*64),
                       dict(settled=1), dict(settled=False), dict(lease=str(uuid4())), dict(profile=[])):
            with self.assertRaises(ValueError):
                check(dict(original, data=original["data"] | change))

    def test_no_unreviewed_parameters_or_changed_authority(self):
        fields = dict(profile="lab", expected_revision=1, expected_generation=0)
        for delta in ({"command": ""}, {"files": []}, {"profile": "remote"}, {"profile": []},
                      {"expected_generation": False}, {"expected_revision": 0}, {"image": "other"}):
            with self.assertRaises(Problem):
                self.call("preview", fields | delta)
        plan = self.plan("lab")
        self.assertIn("create_and_remove_isolated_container", plan["preview"]["permissions"])
        with patch.object(runtime, "run") as execute:
            for obj, name, value in ((self, "binding", "f"*64), (self.links, "access_revision", uuid4()),
                                     (self.links, "revision", 2), (self, "scope", access.Scope(
                                         self.scope.id, self.scope.owner, uuid4()))):
                with patch.object(obj, name, value), self.assertRaises(Problem):
                    self.start(plan)
            with self.assertRaises(Problem):
                self.start(plan | dict(approval_digest="f"*64))
            self.clock += timedelta(minutes=5)
            with self.assertRaises(Problem):
                self.start(plan)
            execute.assert_not_called()
        self.assertFalse(self.published)

    def test_missing_or_replaced_receipt_does_not_authorize_replay(self):
        plan = self.plan()
        self.start(plan)
        self.published[0]["data"]["profile"] = "simulated"
        with self.assertRaises(Problem):
            self.start(plan)
        self.published.clear()
        with self.assertRaises(Problem):
            self.call("status", {}, None, task_id=UUID(plan["id"]))

    def test_completed_task_requires_sealed_history_for_status_and_replay(self):
        plan = self.plan()
        with patch.object(runtime, "run", return_value="completed") as run:
            self.start(plan)
            saved = deepcopy(self.published[0])
            for field, value in (("sha256", "0" * 64), ("created_at", "changed"), ("extra", "unexpected")):
                for action in ("status", "replay"):
                    self.published = [dict(saved, **{field: value})]
                    with self.subTest(field=field, action=action), self.assertRaises(Problem):
                        if action == "status":
                            self.call("status", {}, None, task_id=UUID(plan["id"]))
                        else:
                            self.start(plan)
            run.assert_called_once()

    def test_first_completion_expiring_during_receipt_check_rolls_back(self):
        plan = self.plan()

        def delayed(*args):
            self.clock += timedelta(seconds=runtime.SECONDS)
            return self.records(*args)

        self.links.conn.execute.side_effect = delayed
        with patch.object(runtime, "run", return_value="completed") as run:
            with self.assertRaises(Problem):
                self.start(plan)
            self.assertFalse(self.published)
            self.assertEqual(self.start(plan)["status"], "running")
            run.assert_called_once()

    def test_cancel_during_run_withholds_late_delivery(self):
        plan = self.plan("simulated")
        def cancel(*args):
            canceled = self.call("cancel", {"id": plan["id"]}, "stop")
            self.assertEqual(canceled["status"], "cancel_requested")
            self.assertTrue(args[-1]())
            return "completed"

        with patch.object(runtime, "run", side_effect=cancel):
            reply = self.start(plan)
        self.assertEqual(reply["status"], "canceled")
        self.assertIsNone(reply["result"])
        self.assertFalse(self.published)

    def test_cancel_before_start_is_terminal_even_after_a_lost_cancel_reply(self):
        plan = self.plan()
        target = {"id": plan["id"]}
        with patch.object(runtime, "run", side_effect=AssertionError) as run:
            stopped = self.call("cancel", target, "cancel")
            self.assertEqual(stopped, self.call("cancel", target, "cancel"))
            self.assertEqual(stopped["status"], "canceled")
            self.assertIsNone(stopped["approval_digest"])
            self.assertIsNone(stopped["result"])
            with self.assertRaises(Problem):
                self.start(plan)
            run.assert_not_called()
        self.assertFalse(self.published)

    def test_ambiguous_publication_never_dispatches_a_second_time(self):
        plan = self.plan()
        publish = self.publish

        def uncertain(*args):
            publish(*args)
            raise TimeoutError("synthetic publication interrupted before commit")

        with patch.object(runtime, "run", return_value="completed") as run:
            with patch.object(self, "publish", side_effect=uncertain), self.assertRaises(TimeoutError):
                self.start(plan)
            self.assertFalse(self.published)
            self.assertEqual(self.start(plan)["status"], "running")
            with self.assertRaises(Problem):
                self.start(plan, "different")
            self.clock += timedelta(seconds=runtime.SECONDS + 1)
            with patch.object(runtime, "reconcile", return_value=True):
                settled = self.call("reconcile", {"id": plan["id"]}, "settle")
            self.assertEqual(settled["status"], "interrupted")
            self.assertEqual(self.start(plan), settled)
            run.assert_called_once()
            self.assertFalse(self.published)

    def test_timeout_and_changed_case_discard_results(self):
        def late(*args):
            self.clock += timedelta(seconds=60)
            return "completed"

        with patch.object(runtime, "run", side_effect=late):
            self.assertEqual(self.start(self.plan())["status"], "expired")

        def changed(*args):
            self.links.revision += 1
            return "completed"

        with patch.object(runtime, "run", side_effect=changed):
            self.assertEqual(self.start(self.plan(key="plan2"), "run2")["status"], "interrupted")
        self.assertFalse(self.published)

    def test_crash_blocks_dispatch_until_verified_reconciliation(self):
        first = self.plan("lab")
        with patch.object(runtime, "run", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.start(first)
        second = self.plan(key="preview2")
        with self.assertRaises(Problem):
            self.start(second, "start2")
        target = {"id": first["id"]}
        with self.assertRaises(Problem):
            self.call("reconcile", target, "early")
        self.clock += timedelta(seconds=61)
        with patch.object(runtime, "reconcile", return_value=False):
            self.assertEqual(self.call("reconcile", target, "reset")["status"], "cleanup_pending")
        with self.assertRaises(Problem):
            self.start(second, "start2")
        with patch.object(runtime, "reconcile", return_value=True):
            self.assertEqual(self.call("reconcile", target, "retry")["status"], "interrupted")
        self.assertEqual(self.start(second, "start2")["status"], "completed")
        self.assertEqual(len(self.published), 1)

    def test_revoked_grant_stops_output_and_can_only_be_settled(self):
        plan = self.plan()
        def revoke(*args):
            self.links.access_revision = uuid4()
            return "completed"

        with patch.object(runtime, "run", side_effect=revoke), self.assertRaises(Problem):
            self.start(plan)
        self.assertFalse(self.published)
        with self.assertRaises(Problem):
            self.start(plan)
        self.clock += timedelta(seconds=61)
        reply = self.call("reconcile", {"id": plan["id"]}, "manual")
        self.assertEqual(reply["status"], "interrupted")
        self.assertIsNone(reply["result"])


class TaskRuntimeTests(TestCase):
    def setUp(self):
        self.lease = uuid4()
        self.name = runtime._name(self.lease)
        self.docker = Mock(argv=["synthetic"], options={})
        self.enterContext(patch.object(runtime.example, "_Docker", return_value=self.docker))
        self.process = self.enterContext(patch.object(runtime.subprocess, "Popen"))

    def test_lab_exact_binary_stdin_only_and_confirmed_exit(self):
        identity = "a"*64
        inspect = f"/{self.name} {runtime.IMAGE} 0"
        self.docker.query.side_effect = [runtime.IMAGE + " linux amd64 0", "", identity, identity, inspect,
                                         identity, identity, inspect, identity, ""]
        proc = self.process.return_value
        proc.poll.return_value = proc.returncode = 0
        proc.stdout = BytesIO(runtime.SHA.encode() + b"  -\n")
        self.assertEqual(runtime.run("lab", self.lease, lambda: False), "completed")
        create = self.docker.query.call_args_list[2].args
        self.assertEqual(create[-4:], ("--entrypoint", "/usr/bin/sha256sum", runtime.IMAGE, "-"))
        for opt, val in (("--network", "none"), ("--user", "65534:65534"), ("--pull", "never"),
                         ("--cap-drop", "ALL"), ("--memory", "16m"), ("--log-driver", "none")):
            self.assertEqual(create[create.index(opt)+1], val)
        self.assertIn("--read-only", create)
        self.assertFalse(set(create) & {"--privileged", "--mount", "--volume", "--device", "--env"})
        self.assertEqual(self.process.call_args.args[0], ["synthetic", "start", "--attach", "--interactive", identity])
        proc.stdin.write.assert_called_once_with(runtime.INPUT)
        self.assertEqual(self.docker.query.call_args_list[-2].args, ("rm", "--force", identity))

    def test_never_remove_unknown_or_substituted_container(self):
        self.docker.query.side_effect = ["a"*64, "b"*64]
        self.assertFalse(runtime.reconcile("lab", self.lease))
        self.assertFalse(any(call.args[0] == "rm" for call in self.docker.query.call_args_list))
        self.docker.query.side_effect = OSError("offline")
        self.assertEqual(runtime.run("lab", self.lease, lambda: False), "failed")
        self.process.assert_not_called()

    def test_lost_creation_response_requires_independent_reconciliation(self):
        self.docker.query.side_effect = [runtime.IMAGE + " linux amd64 0", "", TimeoutError()]
        self.assertEqual(runtime.run("lab", self.lease, lambda: False), "cleanup_pending")
        self.assertEqual(self.docker.query.call_count, 3)
        self.process.assert_not_called()

    def test_in_memory_peer_duplicates_expiry_and_wrong_lease(self):
        peer = runtime.ScriptedPeer()
        peer.register(self.lease, runtime.MANIFEST.manifest_sha256)
        first = peer.deliver(self.lease)
        self.assertIs(first, peer.deliver(self.lease))
        with self.assertRaises(ValueError):
            peer.deliver(uuid4())
        self.assertEqual(runtime.run("simulated", self.lease, lambda: False, peer=peer), "completed")
        self.assertIsNone(peer.delivery)
        wrong = Mock()
        wrong.deliver.return_value = first
        self.assertEqual(runtime.run("simulated", uuid4(), lambda: False, peer=wrong), "failed")
        wrong.deliver.side_effect = TimeoutError
        self.assertEqual(runtime.run("simulated", self.lease, lambda: False, peer=wrong), "expired")
        self.assertEqual(runtime.run("simulated", self.lease, lambda: False, clock=iter((0, 0, 60)).__next__), "expired")
        self.assertEqual(runtime.run("local", self.lease, lambda: True), "canceled")
        self.process.assert_not_called()
        self.docker.query.assert_not_called()
