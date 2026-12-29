"""Isolated protocol, authorization and transaction checks. No database, network or credentials."""
from contextlib import contextmanager
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import json
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch
from uuid import UUID

from services.api.errors import Problem
from services.api.workbench import access, connections as api, connections_fixture as fixture, portable


class ConnectionsTests(TestCase):
    def setUp(self):
        self.now = datetime(2026, 12, 26, tzinfo=timezone.utc)
        self.scope = access.Scope(UUID(int=1), UUID(int=2), UUID(int=3))
        self.links = SimpleNamespace(case_id=UUID(int=4), owner_id=self.scope.owner,
                                     access_revision=UUID(int=5), revision=2)
        self.binding = "1"*64
        self.tables = {name: {} for name in (*api.LOCAL_TABLES, "workbench_records")}
        self.seq = 0
        self.enterContext(patch.object(access, "current", side_effect=lambda *a, **kw: self.scope))
        self.links.conn = Mock()
        self.links.conn.execute.side_effect = self.query
        self.links.scope = dict(case=self.links.case_id, owner=self.links.owner_id)

    @contextmanager
    def transaction(self, *, write=False):
        before = deepcopy(self.tables)
        try:
            yield self.links
        except BaseException:
            self.tables = before
            raise

    def query(self, statement, args):
        sql = str(statement).strip()
        result = Mock()
        rows = self.tables["workbench_connections"]
        ops = self.tables["workbench_connection_ops"]
        inbox = self.tables["workbench_inbox"]
        records = self.tables["workbench_records"]
        if sql.startswith("SELECT * FROM workbench_connections"):
            result.mappings.return_value = deepcopy(list(rows.values()))
        elif sql.startswith("SELECT * FROM workbench_connection_ops"):
            result.mappings.return_value.one_or_none.return_value = ops.get(args["op"])
        elif sql.startswith("SELECT clock_timestamp()"):
            result.scalar_one.return_value = self.now
        elif sql.startswith("SELECT COALESCE"):
            result.scalar_one.return_value = len(records)
        elif sql.startswith("SELECT entry FROM workbench_records"):
            result.scalar_one_or_none.return_value = records.get(str(args["id"]))
        elif sql.startswith("INSERT INTO workbench_connections"):
            rows[args["connector"]] = dict(connector=args["connector"], scope_hash=args["pin"],
                state=args["state"], consent_version=args["version"], position=args["position"],
                pending=json.loads(args["pending"]) if args["pending"] else None)
        elif sql.startswith("INSERT INTO workbench_connection_ops"):
            self.assertNotIn(args["op"], ops)
            ops[args["op"]] = dict(scope_hash=args["pin"], connector=args["connector"],
                consent_version=args["version"], outcome=args["outcome"], request_hash=args["request"],
                preview_id=args["preview"])
        elif sql.startswith("SELECT i.id"):
            result.mappings.return_value = [item for item in inbox.values()
                if item["scope_hash"] == args["pin"] and rows[item["connector"]]["state"] == "enabled"
                and rows[item["connector"]]["consent_version"] == item["consent_version"]
                and item["at"] > self.now-timedelta(days=30)]
        elif sql.startswith("UPDATE workbench_inbox"):
            item = inbox.get(args["id"])
            result.rowcount = 0
            if item and item["connector"] == args["connector"] and item["scope_hash"] == args["pin"]:
                item["seen"] = True
                result.rowcount = 1
        elif sql.startswith("INSERT INTO workbench_"):
            target = self.tables[sql.split()[2]]
            self.assertNotIn(args["id"], target)
            self.assertNotIn(args["event"], [item["event_hash"] for item in target.values()])
            target[args["id"]] = dict(connector=args["connector"], scope_hash=args["pin"], seen=False,
                consent_version=args["version"], event_hash=args["event"], id=args["id"], at=self.now)
            result.scalar_one_or_none.return_value = args["id"]
        else:
            self.fail("Unexpected fixture statement")
        return result

    def publish(self, links, row, operation, request):
        self.assertEqual(len(operation), 64)
        self.assertEqual(len(request), 64)
        records = self.tables["workbench_records"]
        self.assertEqual(row["generation"], len(records)+1)
        package = SimpleNamespace(snapshot=SimpleNamespace(case=SimpleNamespace(id=links.case_id)))
        api.validator(row, records, package, {}, {})
        records[row["id"]] = row | {"sha256": "2"*64}

    def call(self, connector=None, action="status", *, key=None, version=1, **payload):
        self.seq += 1
        if action != "status":
            payload["consent_version"] = version
            key = key or f"request-{self.seq}"
        return api.execute(self.transaction, self.binding, key, action, payload,
                           connection_id=connector, publish=self.publish)

    def enable(self, connector):
        return self.call(connector, "enable", version=0)

    def plan(self, connector, scenario="success", *, version=1, **args):
        return self.call(connector, "preview", version=version, scenario=scenario,
                         expected_revision=2, expected_generation=len(self.tables["workbench_records"]),
                         **args)["preview"]

    def confirm(self, preview, **args):
        return self.call(preview["connection_id"], "confirm", id=preview["id"],
                         approval_digest=preview["approval_digest"], version=preview["consent_version"], **args)

    def state(self, connector):
        return next(row for row in self.call()["connections"] if row["id"] == connector)

    def test_registry_closed_destinations_and_manual_subscriptions(self):
        rows = self.call()["connections"]
        self.assertEqual(len(rows), 9)
        self.assertTrue(all(i["state"] == "disabled" and i["manual"] and not i["live"] for i in rows))
        self.assertEqual(len({i["permission"] for i in rows}), len(rows))
        with self.assertRaises(Problem):
            self.plan("local", version=0)
        for field in ("address", "headers", "query", "command", "body", "account", "endpoint"):
            with self.assertRaises(Problem):
                self.call("inbound", "enable", version=0, **{field: "unsupported"})
        with self.assertRaises(Problem):
            self.call("external", "enable", version=0)
        self.enable("outbound")
        with self.assertRaises(Problem):
            self.plan("inbound", version=0)
        for connector in api.IDS:
            if connector != "outbound":
                self.enable(connector)
            preview = self.plan(connector)
            self.assertEqual(preview["cost_ceiling"], 0)
            self.assertEqual(preview["proof"], "offline_fixture")
            self.assertEqual(self.confirm(preview)["outcome"], "success")
            self.assertEqual(self.state(connector)["cursor"], 1)
        self.assertEqual([len(self.tables[k]) for k in api.LOCAL_TABLES[2:]], [5, 2, 2])
        self.assertEqual(len(self.tables["workbench_records"]), 7)
        self.assertEqual(len(self.call()["inbox"]), 2)

    def test_failed_pages_replay_and_unknown_cost_do_not_advance(self):
        self.enable("windows")
        first = self.plan("windows")
        self.confirm(first, key="confirmed")
        self.assertEqual(self.confirm(first, key="confirmed")["outcome"], "success")
        with self.assertRaises(Problem):
            self.confirm(first)
        for scenario in api.SCENARIOS[1:]:
            self.assertEqual(self.confirm(self.plan("windows", scenario))["outcome"], scenario)
            self.assertEqual(self.state("windows")["cursor"], 1)
        self.assertEqual(len(self.tables["workbench_sync"]), 1)
        self.assertEqual(len(self.tables["workbench_records"]), 1)

    def test_outbound_confirms_racing_a_lost_reply_have_one_delivery(self):
        self.enable("outbound")
        for scenario in api.SCENARIOS[1:]:
            with self.subTest(scenario=scenario):
                plan = self.plan("outbound", scenario)
                self.assertEqual(self.confirm(plan, key=scenario)["outcome"], scenario)
                self.assertEqual(self.confirm(plan, key=scenario)["outcome"], scenario)
                self.assertEqual(self.state("outbound")["cursor"], 0)
                self.assertFalse(self.tables["workbench_outbox"] or self.tables["workbench_records"])
        plan = self.plan("outbound")
        respond = api._PEER.respond

        def overlapping_confirmation(preview, position):
            # Both confirmations passed admission before either reply arrived.
            reply = respond(preview, position)
            with patch.object(api._PEER, "respond", side_effect=respond):
                self.assertEqual(self.confirm(plan, key="same")["outcome"], "success")
            return reply

        with patch.object(api._PEER, "respond", side_effect=overlapping_confirmation):
            self.assertEqual(self.confirm(plan, key="same")["outcome"], "success")
        with patch.object(api._PEER, "respond", side_effect=AssertionError):
            self.assertEqual(self.confirm(plan, key="same")["outcome"], "success")
            with self.assertRaises(Problem):
                self.confirm(plan, key="different")
        self.assertEqual(self.state("outbound")["cursor"], 1)
        self.assertEqual(list(self.tables["workbench_outbox"]), [UUID(plan["id"])])
        self.assertEqual(list(self.tables["workbench_records"]), [plan["id"]])
        self.assertIsNone(self.tables["workbench_connections"]["outbound"]["pending"])
        self.call("outbound", "revoke")
        with self.assertRaises(Problem):
            self.confirm(plan, key="same")

    def test_status_only_inbox_read_pause_disable_and_revoke(self):
        for connector in ("local", "inbound"):
            self.enable(connector)
            preview = self.plan(connector)
            self.confirm(preview)
            self.assertEqual(self.confirm(self.plan(connector, "duplicate"))["outcome"], "duplicate")
        self.assertFalse(self.tables["workbench_records"])
        notice = self.call()["inbox"][0]
        self.assertEqual(set(notice), {"id", "connection_id", "status", "read", "received_at"})
        with self.assertRaises(Problem):
            self.call("inbound", "read", id=notice["id"])
        self.call("local", "read", id=notice["id"])
        self.assertTrue(self.call()["inbox"][0]["read"])
        stale = self.plan("local")
        self.call("local", "pause")
        self.assertEqual(len(self.call()["inbox"]), 1)
        with self.assertRaises(Problem):
            self.confirm(stale)
        self.call("local", "enable", version=2)
        self.assertEqual(self.state("local")["cursor"], 1)
        self.call("local", "disable", version=3)
        with self.assertRaises(Problem):
            self.plan("local", version=4)
        self.call("inbound", "revoke")
        self.assertFalse(self.call()["inbox"])
        self.assertEqual(self.state("inbound")["cursor"], 0)

    def test_approval_bound_to_scope_case_session_and_expiry(self):
        self.enable("search")
        plan = self.plan("search")
        with patch.object(api._PEER, "respond") as peer:
            for target, name, replacement in (
                (self, "binding", "3"*64), (self.links, "revision", 3),
                (self.links, "access_revision", UUID(int=44)),
                (self, "scope", access.Scope(self.scope.id, self.scope.owner, UUID(int=9))),
            ):
                with patch.object(target, name, replacement), self.assertRaises(Problem):
                    self.confirm(plan)
            with self.assertRaises(Problem):
                self.confirm(plan | {"approval_digest": "0"*64})
            self.now += timedelta(minutes=2)
            self.assertEqual(self.confirm(plan)["outcome"], "expired")
            peer.assert_not_called()

    def test_delayed_reply_after_revocation_and_permission_inheritance(self):
        self.enable("inbound")
        approved = self.plan("inbound")
        original = api._PEER.respond

        def revoke(preview, position):
            answer = original(preview, position)
            self.call("inbound", "revoke")
            return answer

        with patch.object(api._PEER, "respond", side_effect=revoke), self.assertRaises(Problem):
            self.confirm(approved)
        self.assertFalse(self.tables["workbench_inbox"])
        self.assertEqual(self.state("inbound")["state"], "revoked")
        self.call("inbound", "enable", version=2)
        self.confirm(self.plan("inbound", version=3))
        self.links.access_revision = UUID(int=222)
        self.assertEqual(self.state("inbound")["state"], "disabled")
        self.assertFalse(self.call()["inbox"])

    def test_cursor_rollback_on_failed_or_late_publication(self):
        self.enable("inventory")
        preview = self.plan("inventory")
        normal = self.publish

        def late(*args):
            normal(*args)
            self.now += timedelta(seconds=30)

        for change in (late, Mock(return_value=None)):
            with patch.object(self, "publish", change), self.assertRaises(Problem):
                self.confirm(preview)
            self.assertEqual(self.state("inventory")["cursor"], 0)
            self.assertFalse(self.tables["workbench_records"])
            self.assertFalse(self.tables["workbench_sync"])
        self.assertEqual(self.confirm(preview)["outcome"], "success")

    def test_unsupported_message_content_and_cross_identity_replay(self):
        self.enable("inbound")
        for change in ("command", "signature", "identity", "request"):
            plan = self.plan("inbound")
            reply = api._PEER.respond(plan, 0)
            if change == "command":
                reply.data["records"] = [{"status": "ready", "action": "unsupported"}]
                reply = fixture.Reply(reply.actor, reply.data, api._PEER._seal("inbound", reply.data))
            elif change == "request":
                reply.data["request"] = "1"*64
                reply = fixture.Reply(reply.actor, reply.data, api._PEER._seal("inbound", reply.data))
            elif change == "identity":
                reply = fixture.Reply(fixture.identity("outbound"), reply.data, api._PEER._seal("outbound", reply.data))
            else:
                reply = fixture.Reply(reply.actor, reply.data, b"unverified")
            with patch.object(api._PEER, "respond", return_value=reply):
                self.assertEqual(self.confirm(plan)["outcome"], "denied")
        self.assertFalse(self.tables["workbench_inbox"])
        self.assertFalse(self.tables["workbench_records"])

    def test_finding_link_and_closed_v5_receipt(self):
        identity = str(UUID(int=11))
        finding = dict(kind="finding", id=identity, data=dict(kind="json_logs", association_id=str(UUID(int=12)),
            observation_id="b"*64, evidence=dict(origin=dict(association_id=str(UUID(int=12)),
            case_id=str(self.links.case_id)), observation=dict(id="b"*64, fields={"utc_timestamp": None}))))
        self.tables["workbench_records"][identity] = finding
        self.enable("windows")
        with self.assertRaises(Problem):
            self.plan("windows", source_id=identity)
        self.enable("splunk")
        preview = self.plan("splunk", source_id=identity)
        self.assertEqual(preview["source"]["observation_id"], "b"*64)
        self.confirm(preview)
        row = self.tables["workbench_records"][preview["id"]]
        self.assertEqual(row["references"], [identity])
        pkg = SimpleNamespace(snapshot=SimpleNamespace(case=SimpleNamespace(id=self.links.case_id)))
        for extra in ("address", "approval_digest", "scope_hash", "subscription_id", "cursor"):
            with self.assertRaises(ValueError):
                api.validator(dict(row, data=row["data"] | {extra: 1}), {identity: finding}, pkg, {}, {})
        with self.assertRaises(ValueError):
            api.validator(dict(row, references=[]), {}, pkg, {}, {})

    def test_v5_round_trip_without_connection_authority(self):
        self.enable("advisory")
        self.confirm(self.plan("advisory"))
        row, = self.tables["workbench_records"].values()
        record = {key: value for key, value in row.items() if key != "sha256"}
        case = SimpleNamespace(id=self.links.case_id, revision=2, created_at=self.now)
        pkg = SimpleNamespace(snapshot=SimpleNamespace(case=case))
        body = portable.build(case.id, case.revision, [record])
        checked = portable.validate(body, pkg, {}, {}, validators={"integration_receipt": api.validator})
        self.assertEqual(checked["generation"], 1)
        for private in ("pending", "scope_hash", "consent_version", "delivery_address", "subscription_id",
                        "approval_digest", "cursor", "inbound", "binding"):
            self.assertNotIn(private, json.dumps(checked))
