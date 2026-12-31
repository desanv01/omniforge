"""Synthetic lease, detached Review series and inert command-adapter contracts."""
from contextlib import contextmanager
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from io import BytesIO
import json
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch
from uuid import UUID, uuid4

from infra.ide import workbench as runtime
from packages.contracts.evidence.models import Provenance
from packages.contracts.source import snapshot
from services.api.errors import Problem
from services.api.review import edits
from services.api.workbench import access, ide, ide_change as change, portable

ORIGIN = "http://127.0.0.1:8827"
EDITED = b"Workbench training\nReview complete\n"


class LeaseTests(TestCase):
    def setUp(self):
        self.clock = datetime(2026, 12, 26, tzinfo=timezone.utc)
        self.scope = access.Scope(uuid4(), uuid4(), uuid4())
        self.links = SimpleNamespace(case_id=uuid4(), owner_id=self.scope.owner, revision=2,
                                     access_revision=uuid4(), conn=Mock(), require_access=Mock())
        self.binding = "a" * 64
        self.rows, self.published = {}, []
        self.links.conn.execute.side_effect = self.records
        self.enterContext(patch.object(access, "current", side_effect=lambda *a, **kw: self.scope))
        self.enterContext(patch.object(ide.db, "lock"))
        self.enterContext(patch.object(ide._Store, "sql", side_effect=self.sql))
        self.enterContext(patch.object(runtime, "_Docker", side_effect=AssertionError("No Docker")))
        self.start = self.enterContext(patch.object(runtime, "start", return_value={"url": "local", "ticket": "one"}))
        self.read = self.enterContext(patch.object(runtime, "read", return_value=EDITED))
        self.stop = self.enterContext(patch.object(runtime, "stop", return_value=True))
        self.tree = snapshot.build_source_snapshot(snapshot.SourceTreeRequest(
            Provenance(source_system="review", source_entity="supplied_files", source_id="exercise",
                       migration_version="review-v1"),
            (snapshot.SourceFileInput(change.NAME, change.BASE, change.SHA, len(change.BASE)),)))
        self.member = dict(id=str(uuid4()), path=change.NAME, sha256=change.SHA, origin_sha256=change.SHA,
                           association_id=str(uuid4()), association_revision=1, encoding="utf-8", newline="lf")
        self.series = edits.Series(self.links.case_id, str(uuid4()), self.tree, self.member, {})
        self.enterContext(patch.object(edits, "_series", return_value=self.series))
        self.journal = Mock(version=1, links=self.links)
        self.journal.add.side_effect = self.add
        self.enterContext(patch.object(change.journal, "Journal", return_value=self.journal))
        self.finish = self.enterContext(patch.object(change.journal, "finish"))

    def add(self, kind, data):
        self.assertEqual(kind, "copy")
        identity = str(uuid4())
        self.series.copies[identity] = data
        return identity

    def publish(self, links, row, op, fingerprint):
        self.assertIs(links, self.links)
        self.assertEqual(len(op), 64)
        self.assertEqual(len(fingerprint), 64)
        self.published = portable.build(links.case_id, links.revision, [row])["records"]

    def records(self, statement, params):
        self.assertIn("FROM workbench_records", str(statement))
        self.assertEqual(params["case"], self.links.case_id)
        return [(self.scope.id, self.scope.owner, UUID(item["id"]), item["generation"], item)
                for item in self.published]

    @contextmanager
    def tx(self, *, write=False):
        old = deepcopy((self.rows, self.published, self.series.copies))
        try:
            yield self.links
        except BaseException:
            self.rows, self.published, self.series.copies = old
            raise

    def sql(self, statement, **params):
        result = Mock(rowcount=1)
        if "jsonb_exists" in statement:
            row = next((r for r in self.rows.values() if params["op"] in r["operations"]), None)
            result.mappings.return_value.one_or_none.return_value = deepcopy(row)
        elif "SELECT * FROM workbench_ide_leases" in statement:
            result.mappings.return_value.one_or_none.return_value = deepcopy(self.rows.get(params["id"]))
        elif "clock_timestamp()" in statement:
            result.scalar_one.return_value = self.clock
        elif "COALESCE(max(generation)" in statement:
            result.scalar_one.return_value = len(self.published)
        elif "SELECT count(*)" in statement:
            result.scalar_one.return_value = len(self.rows)
        elif "SELECT EXISTS" in statement:
            result.scalar_one.return_value = any(r["status"] in ide._ACTIVE for r in self.rows.values())
        elif statement.startswith(("INSERT", "UPDATE")):
            row = deepcopy(params)
            row["operations"] = json.loads(row["operations"])
            if statement.startswith("INSERT"):
                row["source"] = json.loads(row["source"])
            self.rows[row["id"]] = row
        else:
            self.fail("Unexpected SQL")
        return result

    def call(self, action, payload, *, key=None):
        return ide.execute(self.tx, self.binding, key or action, action, payload, origin=ORIGIN, publish=self.publish)

    def plan(self, **kw):
        return self.call("preview", dict(snapshot_id=self.series.snapshot_id, member_id=self.member["id"],
                                         expected_revision=2, expected_generation=0, **kw))

    def run_guest(self):
        plan = self.plan()
        request = dict(id=plan["id"], approval_digest=plan["approval_digest"])
        self.assertEqual(self.call("start", request)["launch"]["ticket"], "one")
        self.assertIsNone(self.call("start", request)["launch"])
        self.start.assert_called_once()
        self.assertNotIn("'ticket'", str(self.rows))
        return {"id": plan["id"]}

    def proposal(self):
        ref = self.run_guest()
        changed = self.call("changes", ref)["changes"]
        self.assertEqual(changed["changed_lines"], 1)
        self.assertEqual(changed["after"], EDITED.decode())
        self.assertEqual(changed["before"], change.BASE.decode())
        return dict(**ref, preview_sha256=changed["preview_sha256"])

    def test_publish_replay_portability_and_existing_review_rollback(self):
        req = self.proposal()
        result = self.call("publish", req)
        self.assertEqual(result["status"], "published")
        self.assertEqual(self.call("publish", req), result)
        self.assertEqual(self.series.head, result["copy_id"])
        self.assertEqual(self.tree.content_for(change.NAME), change.BASE)
        self.assertEqual(self.series.version(self.series.head)[0], EDITED)
        self.finish.assert_called_once()
        self.read.assert_called_with(UUID(req["id"]), freeze=True)
        self.assertEqual(len(self.published), 1)
        rollback = dict(snapshot_id=self.series.snapshot_id, member_id=self.member["id"],
                        parent_id=self.series.head, target_id=None, reason="Restore the exercise")
        back = edits.dispatch(self.journal, "edit_rollback_preview", rollback)
        edits.dispatch(self.journal, "edit_rollback", dict(**rollback, preview_sha256=back["preview_sha256"]))
        self.assertEqual(self.series.version(self.series.head)[0], change.BASE)
        self.assertEqual(self.call("publish", req), result)
        self.assertNotEqual(self.series.head, result["copy_id"])
        self.assertEqual(len(self.published), 1)
        origin = SimpleNamespace(id=UUID(self.member["association_id"]), sha256=change.SHA,
                                 original_name=change.NAME, revision=1)
        package = SimpleNamespace(snapshot=SimpleNamespace(origins=[origin]), blobs={change.SHA: change.BASE})
        review = dict(records=[
            dict(id=self.series.snapshot_id, kind="snapshot",
                 data=dict(snapshot_sha256=self.tree.snapshot_sha256, members=[self.member])),
            dict(id=result["copy_id"], kind="copy", data=self.series.copies[result["copy_id"]])])
        record, = self.published
        ide.validator(record, {}, package, {}, review)
        with self.assertRaises(ValueError):
            ide.validator(record, {"previous": record}, package, {}, review)
        for field, value in (("line", True), ("result_sha256", change.SHA), ("settled", False),
                             ("engine", "other"), ("ticket", "none"), ("copy_id", str(uuid4()))):
            with self.subTest(field=field), self.assertRaises(ValueError):
                ide.validator(dict(record, data={**record["data"], field: value}), {}, package, {}, review)

    def test_grant_rotation_blocks_existing_connection_and_fresh_owner_can_only_settle(self):
        ref = self.run_guest()
        check = self.start.call_args.args[3]
        self.assertTrue(check())
        self.links.access_revision = uuid4()
        self.assertFalse(check())
        with self.assertRaises(Problem):
            self.call("changes", ref)
        self.assertEqual(self.call("reconcile", ref)["status"], "closed")
        self.read.assert_not_called()

    def test_lost_publish_reply_requires_visible_matching_copy_and_receipt(self):
        request = self.proposal()
        result = self.call("publish", request)
        identity = UUID(request["id"])
        copy = result["copy_id"]
        saved = deepcopy(self.published)
        versions = deepcopy(self.series.copies)
        reads = self.read.call_count
        for fault in ("missing_receipt", "replaced_receipt", "missing_copy", "changed_copy", "wrong_copy",
                      "damaged_seal", "missing_seal", "changed_timestamp", "extra_field", "changed_grant"):
            with self.subTest(fault=fault):
                self.published, self.series.copies = deepcopy(saved), deepcopy(versions)
                self.rows[identity]["copy_id"] = UUID(copy)
                self.links.access_revision = self.rows[identity]["grant_id"]
                if fault == "missing_receipt":
                    self.published.clear()
                elif fault == "replaced_receipt":
                    entry = self.published[0]
                    entry.pop("sha256")
                    entry["data"]["result_sha256"] = change.SHA
                    self.published = portable.build(self.links.case_id, self.links.revision, [entry])["records"]
                elif fault == "damaged_seal":
                    self.published[0]["sha256"] = "0" * 64
                elif fault == "missing_seal":
                    self.published[0].pop("sha256")
                elif fault == "changed_timestamp":
                    self.published[0]["created_at"] = (self.clock + timedelta(seconds=1)).isoformat()
                elif fault == "extra_field":
                    self.published[0]["extra"] = "unexpected"
                elif fault == "changed_grant":
                    self.links.access_revision = uuid4()
                elif fault == "missing_copy":
                    self.series.copies.clear()
                elif fault == "changed_copy":
                    self.series.copies[copy]["text"] = "Different bytes"
                else:
                    self.rows[identity]["copy_id"] = uuid4()
                with self.assertRaises(Problem):
                    self.call("publish", request)
                with self.assertRaises(Problem):
                    ide.execute(self.tx, self.binding, None, "status", {}, lease_id=identity)
        self.assertEqual(self.read.call_count, reads)
        self.finish.assert_called_once()

    def test_binding_or_changed_manifest_cannot_dispatch(self):
        plan = self.plan()
        req = dict(id=plan["id"], approval_digest=plan["approval_digest"])
        self.binding = "b"*64
        with self.assertRaises(Problem):
            self.call("start", req)
        self.binding = "a"*64
        self.journal.version += 1
        with self.assertRaises(Problem):
            self.call("start", req)
        self.start.assert_not_called()

    def test_stale_preview_never_publishes(self):
        request = self.proposal()
        self.read.return_value = b"Workbench training\nAnother saved line\n"
        with self.assertRaises(Problem):
            self.call("publish", request)
        self.assertFalse(self.published or self.series.copies)
        self.assertEqual(self.rows[UUID(request["id"])]["status"], "interrupted")

    def test_cleanup_failure_remains_pending_until_reconciled(self):
        request = self.proposal()
        self.stop.return_value = False
        self.assertEqual(self.call("publish", request)["status"], "cleanup_pending")
        self.assertFalse(self.series.copies)
        self.stop.return_value = True
        self.assertEqual(self.call("reconcile", {"id": request["id"]})["status"], "closed")

    def test_cancel_preview_revokes_consent_without_starting_or_stopping(self):
        plan = self.plan()
        ref = {"id": plan["id"]}
        closed = self.call("close", ref)
        self.assertEqual(closed["status"], "closed")
        self.assertIsNone(closed["approval_digest"])
        self.assertEqual(self.call("close", ref), closed)
        with self.assertRaises(Problem):
            self.call("start", dict(**ref, approval_digest=plan["approval_digest"]))
        self.start.assert_not_called()
        self.stop.assert_not_called()

    def test_stale_preview_cancel_cannot_stop_a_guest_started_in_another_tab(self):
        plan = self.plan()
        cancel = dict(id=plan["id"], expected_status="planned", expected_generation=0)
        self.call("start", dict(id=plan["id"], approval_digest=plan["approval_digest"]))
        with self.assertRaises(Problem):
            self.call("close", cancel)
        with self.assertRaises(Problem):
            self.call("reconcile", dict(cancel, expected_status="running", expected_generation=1))
        self.assertEqual(self.rows[UUID(plan["id"])]["status"], "running")
        self.stop.assert_not_called()
        confirmed = dict(cancel, expected_status="running")
        self.assertEqual(self.call("close", confirmed, key="confirmed")["status"], "closed")
        self.assertEqual(self.call("close", confirmed, key="confirmed")["status"], "closed")
        self.stop.assert_called_once_with(UUID(plan["id"]))

    def test_cancel_pending_blocks_publication_and_reconciles_only_the_same_lease(self):
        request = self.proposal()
        ref = {"id": request["id"]}
        identity = UUID(ref["id"])
        self.stop.return_value = False
        pending = self.call("close", ref)
        self.assertEqual(pending["status"], "cleanup_pending")
        self.assertEqual(ide.execute(self.tx, self.binding, None, "status", {}, lease_id=identity), pending)
        self.assertFalse(self.start.call_args.args[3]())
        with self.assertRaises(Problem):
            self.call("publish", request)
        self.read.assert_called_once_with(identity, freeze=False)
        with self.assertRaises(Problem):
            self.call("reconcile", {"id": str(uuid4())})
        self.stop.assert_called_once_with(identity)
        self.stop.return_value = True
        closed = self.call("reconcile", ref)
        self.assertEqual(closed["status"], "closed")
        self.assertEqual(self.call("reconcile", ref), closed)
        self.assertEqual(self.stop.call_count, 2)
        self.stop.assert_called_with(identity)
        self.assertFalse(self.series.copies or self.published)
        self.assertFalse(any(row["status"] in ide._ACTIVE for row in self.rows.values()))

    def test_expiry_does_not_clear_an_unverified_guest_after_worker_loss(self):
        ref = self.run_guest()
        identity = UUID(ref["id"])
        self.clock = self.rows[identity]["deadline"]
        self.assertFalse(self.start.call_args.args[3]())
        self.stop.return_value = False
        self.start.call_args.args[4]()
        result = ide.execute(self.tx, self.binding, None, "status", {}, lease_id=identity)
        self.assertEqual(result["status"], "cleanup_pending")
        self.assertIsNone(result["launch"])
        self.stop.return_value = True
        self.assertEqual(self.call("reconcile", ref)["status"], "expired")
        self.stop.assert_called_with(identity)
        self.read.assert_not_called()
        self.assertFalse(self.series.copies or self.published)

    def test_approval_window_and_abandoned_runtime(self):
        plan = self.plan()
        req = dict(id=plan["id"], approval_digest=plan["approval_digest"])
        self.clock += timedelta(minutes=3)
        with self.assertRaises(Problem):
            self.call("start", req)
        self.start.assert_not_called()
        self.clock -= timedelta(minutes=1)
        self.start.side_effect = ValueError("Unverified guest")
        self.stop.return_value = False
        self.assertEqual(self.call("start", req)["status"], "cleanup_pending")
        self.stop.return_value = True
        self.assertEqual(self.call("reconcile", {"id": plan["id"]})["status"], "closed")
        self.assertFalse(self.published or self.series.copies)

    def test_creation_uncertain_remains_recoverable_until_deadline(self):
        plan = self.plan()
        req = dict(id=plan["id"], approval_digest=plan["approval_digest"])
        self.start.side_effect = runtime.CreationPending()
        self.assertEqual(self.call("start", req)["status"], "cleanup_pending")
        with self.assertRaises(Problem):
            self.call("reconcile", {"id": plan["id"]})
        self.stop.assert_not_called()
        self.clock += timedelta(seconds=runtime.SECONDS + 1)
        self.assertEqual(self.call("reconcile", {"id": plan["id"]})["status"], "expired")
        self.stop.assert_called_once_with(UUID(plan["id"]))

    def test_preflight_failure_does_not_depend_on_cleanup(self):
        plan = self.plan()
        self.start.side_effect = runtime.NotSubmitted()
        self.assertEqual(self.call("start", dict(id=plan["id"], approval_digest=plan["approval_digest"]))["status"], "failed")
        self.stop.assert_not_called()

    def test_crash_or_invalid_change_never_publishes(self):
        ref = self.run_guest()
        self.read.return_value = change.BASE
        with self.assertRaises(Problem):
            self.call("changes", ref)
        for failure in (OSError(), TimeoutError(), ValueError()):
            self.read.side_effect = failure
            with self.assertRaises(Problem):
                self.call("changes", ref)
            self.stop.assert_not_called()
            self.assertEqual(self.rows[UUID(ref["id"])]["status"], "running")
        self.read.side_effect = None
        self.read.return_value = EDITED
        self.assertEqual(self.call("changes", ref)["changes"]["after"], EDITED.decode())
        self.start.call_args.args[4]()
        self.assertEqual(self.rows[UUID(ref["id"])]["status"], "interrupted")
        self.assertFalse(self.published or self.series.copies)

    def test_case_generation_and_review_version_are_rechecked(self):
        ref = self.run_guest()
        valid = self.start.call_args.args[3]
        self.links.revision += 1
        self.assertFalse(valid())
        self.links.revision -= 1
        self.published.append({"other": True})
        self.assertFalse(valid())
        self.published.clear()
        self.journal.version += 1
        self.assertFalse(valid())
        self.start.call_args.args[4]()
        self.stop.assert_called_once_with(UUID(ref["id"]))
        self.assertEqual(self.rows[UUID(ref["id"])]["status"], "interrupted")

    def test_expiry_during_publication_rolls_back_copy_and_receipt(self):
        request = self.proposal()
        self.publish = lambda *args: setattr(self, "clock", self.clock + timedelta(seconds=901))
        with self.assertRaises(Problem):
            self.call("publish", request)
        self.assertFalse(self.published or self.series.copies)
        self.assertEqual(self.rows[UUID(request["id"])]["status"], "expired")

    def test_disallowed_files_commands_and_payloads(self):
        for field in ("path", "command", "shell", "extensions", "debug"):
            with self.subTest(field=field), self.assertRaises(Problem):
                self.plan(**{field: "unused"})
        for raw in (change.BASE, EDITED + b"\n", EDITED.replace(b"\n", b"\r\n"), b"\xef\xbb\xbf" + EDITED,
                    EDITED.replace(b"complete", b"0"*121), b"Workbench training\n<tag>\n"):
            with self.assertRaises(Problem):
                change.candidate(raw)
        self.member["path"] = "other.txt"
        with self.assertRaises(Problem):
            self.plan()


class AdapterTests(TestCase):
    def test_mismatched_starting_bytes_never_activate_listener(self):
        docker = Mock(argv=["synthetic"], options={})
        docker.query.return_value = EDITED.hex()
        host = runtime._Host(docker, runtime.time.monotonic() + 60)
        proc = Mock(stdin=BytesIO(), stdout=BytesIO(b"ready\n"))
        proc.poll.return_value = None
        with patch.object(runtime, "_create", return_value="1"*64), patch.object(runtime, "_Relay") as relay, \
                patch.object(runtime.subprocess, "Popen", return_value=proc):
            relay.return_value.server_address = ("127.0.0.1", 12345)
            with self.assertRaises(ValueError):
                host.begin(runtime._name(uuid4()), ORIGIN, lambda: True, lambda: None)
            relay.return_value.serve_forever.assert_not_called()
        self.assertEqual(docker.query.call_args.args[-1], runtime.guest.READ)

    def test_unrelated_loopback_connection_never_reaches_guest_pipe(self):
        host = "ide-" + "7"*32 + ".localhost:2222"
        raw = b"GET / HTTP/1.1\r\nHost: " + host.encode() + b"\r\n\r\n"
        sock = Mock()
        sock.recv.side_effect = [raw[:5], raw[5:]]
        self.assertEqual(runtime._opening(sock, host), raw)
        for invalid in (raw.replace(b"GET", b"CONNECT"), raw.replace(b":2222", b":1111"),
                        raw[:-2] + b"Host: other\r\n\r\n", b"", b"X"*16385):
            sock.recv.side_effect = [invalid]
            self.assertIsNone(runtime._opening(sock, host))

    def test_creation_argv_and_identity(self):
        docker, token, image = Mock(), "1"*64, "sha256:" + "2"*64
        name = runtime._name(uuid4())
        pin = image + " linux amd64"
        docker.query.side_effect = [pin, "", token, token,
                                    f"/{name} {runtime.IMAGE} {image} {name} none true 1000:1000 0 0", pin]
        self.assertEqual(runtime._create(docker, name), token)
        args = docker.query.call_args_list[2].args
        for flag, value in (("--network", "none"), ("--pull", "never"), ("--user", "1000:1000"),
                            ("--entrypoint", runtime.NODE), ("--cap-drop", "ALL"), ("--log-driver", "none")):
            self.assertEqual(args[args.index(flag)+1], value)
        self.assertIn("--read-only", args)
        self.assertFalse({"--mount", "--publish", "--volume", "--privileged"} & set(args))
        self.assertEqual(args[-3:], (runtime.IMAGE, "-e", runtime.guest.PROGRAM))
        self.assertIn(runtime.guest.MAIN, runtime.guest.PROGRAM)
        self.assertNotIn("--allow-child-process", runtime.guest.PROGRAM)
        self.assertLess(len(runtime.guest.PROGRAM), 26000)

    def test_unknown_container_never_removed(self):
        docker = Mock()
        docker.query.side_effect = ["a"*64, "not owned", "sha256:" + "2"*64 + " linux amd64"]
        with patch.object(runtime, "_Docker", return_value=docker):
            self.assertFalse(runtime.stop(uuid4()))
        self.assertNotIn("rm", [call.args[0] for call in docker.query.call_args_list])

    def test_reconcile_verifies_removal_by_exact_identity(self):
        identity, docker = uuid4(), Mock()
        name, token, image = runtime._name(identity), "9"*64, "sha256:" + "0"*64
        docker.query.side_effect = [token, f"/{name} {runtime.IMAGE} {image} {name} none true 1000:1000 0 0",
                                    image + " linux amd64", token, ""]
        with patch.object(runtime, "_Docker", return_value=docker):
            self.assertTrue(runtime.stop(identity))
        self.assertEqual(docker.query.call_args_list[-2].args, ("rm", "--force", token))
        self.assertEqual(docker.query.call_args_list[-1].args[-1], "name=^/" + name + "$")

    def test_unavailable_engine_and_late_create_have_different_custody(self):
        identity, docker = uuid4(), Mock()
        name, token, image = runtime._name(identity), "9"*64, "sha256:" + "0"*64
        pin = image + " linux amd64"
        with patch.object(runtime, "_Docker", return_value=docker):
            docker.query.side_effect = FileNotFoundError()
            with self.assertRaises(runtime.NotSubmitted):
                runtime.start(identity, ORIGIN, 60, lambda: True, lambda: None)
            self.assertNotIn(identity, runtime._LIVE)
            self.assertEqual(docker.query.call_count, 1)
            docker.query.side_effect = [pin, "", TimeoutError(), "", "",
                                        token, f"/{name} {runtime.IMAGE} {image} {name} none true 1000:1000 0 0",
                                        pin, token, ""]
            with self.assertRaises(runtime.CreationPending):
                runtime.start(identity, ORIGIN, 60, lambda: True, lambda: None)
            self.assertNotIn(identity, runtime._LIVE)
            self.assertTrue(runtime.stop(identity))
        self.assertEqual(docker.query.call_args_list[-2].args, ("rm", "--force", token))

    def test_no_arbitrary_origins_or_ids(self):
        self.assertTrue(runtime.trusted(ORIGIN))
        for origin in (None, "http://127.0.0.1:80", "http://127.0.0.1:65536", ORIGIN + "/", ORIGIN + ".invalid",
                       "http://localhost:8827", ORIGIN + "\n"):
            self.assertFalse(runtime.trusted(origin))
        with self.assertRaises(ValueError):
            runtime._name("bad")
