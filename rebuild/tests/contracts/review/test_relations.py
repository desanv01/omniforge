"""Synthetic journal tests. No database, browser, provider or source runtime."""
from contextlib import nullcontext
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch
from uuid import uuid4

from services.api.errors import Problem
from services.api.review import browser_import, contracts, example, journal, relations as rel
from services.api.review.store import Links, unavailable


class Memory:
    def __init__(self):
        self.links = SimpleNamespace(case_id=uuid4(), revision=1, access_revision=uuid4(), owner_id=uuid4())
        self.version = 1
        self.rows, self.hidden = {}, set()

    def records(self):
        return [r for k, r in self.rows.items() if k not in self.hidden]

    def add(self, kind, data, record_id=None):
        key = str(record_id or uuid4())
        self.rows[key] = dict(kind=kind, id=key, seq=len(self.rows) + 1, data=data, archived=False)
        self.version += 1
        return key

    def sql(self, statement, **params):
        if "selection" in params:
            result = sum(row["kind"] == "declaration" and
                         row["data"]["request"]["selection_id"] == params["selection"]
                         for row in self.rows.values())
        elif "prior" in params:
            result = any(row["kind"] == "declaration" and
                         row["data"]["request"]["previous_id"] == params["prior"]
                         for row in self.rows.values())
        else:
            result = any(row["kind"] == "anchor" and row["data"]["request"]["id"] == params["browser"]
                         for row in self.rows.values())
        return SimpleNamespace(scalar_one=lambda: result)


class RelationTests(TestCase):
    def write(self, action, **body):
        return rel.dispatch(self.j, "relation_" + action, body)["id"]

    def asset(self, label="Handbook"):
        return self.write("asset", label=label, aliases=["Example"], provenance="declared", observed_at=None,
                          freshness="unknown", status="unresolved", reason="Training example")

    def cite(self, start, end):
        return self.write("anchor", kind="browser", id=self.browser, sequence=0,
                          start_byte=start, end_byte=end)

    def setUp(self):
        self.j = Memory()
        self.a, self.b = self.asset(), self.asset()
        self.browser = self.j.add("browser", browser_import.parse_submission(
            dict(kind="text", name="case.txt", content="Café Café", retain_bodies=False)))
        self.c, self.d = self.cite(0, 5), self.cite(6, 11)
        self.selection = self.write("select", label="Training", node_ids=[self.a, self.b, self.c, self.d])
        self.query = dict(selection_id=self.selection, root=self.a, radius=1, predicate=None, status=None)
        self.declaration = dict(selection_id=self.selection, source=self.a, target=self.b, predicate="references",
                                provenance="declared", status="unresolved", reason="The two observations disagree",
                                citations=[dict(id=self.c, stance="support"), dict(id=self.d, stance="contradiction")],
                                valid_from=None, valid_until=None, previous_id=None)

    def edge(self, **change):
        return self.write("declare", **{**self.declaration, **change})

    def view(self, **change):
        return rel.dispatch(self.j, "relation_view", {**self.query, **change})

    def verify(self, view, **change):
        return rel.dispatch(self.j, "relation_verify", dict(
            self.query, reportSha256=view["reportSha256"], report_sha256=view["report_sha256"]) | change)

    def test_names_do_not_merge_and_repeated_text_has_separate_pins(self):
        edge = self.edge()
        payload = json.loads(self.view()["payload"])
        nodes = {node["id"]: node for node in payload["nodes"]}
        self.assertEqual(set(nodes), {self.a, self.b, self.c, self.d})
        self.assertEqual(nodes[self.a]["label"], nodes[self.b]["label"])
        self.assertEqual(nodes[self.c]["text"], "Café")
        self.assertEqual([nodes[k]["pin"]["start_byte"] for k in (self.c, self.d)], [0, 6])
        self.assertEqual(payload["edges"][0], dict(self.declaration, id=edge, revision=1))
        self.assertEqual(rel.visible_records(self.j, self.j.records()), [self.j.rows[self.browser]])
        rel.validate_records(self.j)

    def read_state(self, payload, **changes):
        links = Links(Mock(), Path("."), self.j.links.case_id, self.j.links.owner_id,
                      self.j.links.revision, self.j.links.access_revision)
        links.conn.execute.return_value.scalar_one_or_none.return_value = self.j.version
        tx = Mock(return_value=nullcontext(links))
        request = contracts.Work(action="state", payload=payload, expected_revision=links.revision,
                                 version=0, access_revision=links.access_revision).model_copy(update=changes)
        with patch.object(journal.Journal, "records", return_value=deepcopy(self.j.records())) as read, \
                patch.object(journal.Journal, "visible_capacity", return_value=(100, 3)), \
                patch.object(journal.Journal, "activity", return_value=([], None)), \
                patch.object(example, "available", return_value=False):
            response = journal.execute(tx, request, str(uuid4()), "training", None)
        tx.assert_called_once_with(write=False, observed=[self.j.version])
        read.assert_called_once()
        self.assertEqual((response.version, response.case_revision, response.access_revision),
                         (self.j.version, links.revision, links.access_revision))
        return response.result

    def test_relationship_state_has_one_authorized_snapshot_and_no_generic_graph(self):
        edge = self.edge()
        generic = self.read_state({})
        self.assertNotIn("relation_options", generic)
        self.assertNotIn(self.a, json.dumps(generic))
        for hidden in (set(), {self.browser}, {self.b}, {self.c}, {edge}):
            self.j.hidden = hidden
            expected = rel.dispatch(self.j, "relation_options", {})
            state = self.read_state({"view": "relationships"})
            self.assertEqual(state.pop("relation_options"), expected)
            self.assertEqual(state, self.read_state({}))
            for key in hidden:
                self.assertNotIn(key, json.dumps(expected))

    def test_relationship_state_refuses_confused_or_stale_scope(self):
        view = {"view": "relationships"}
        for changes in (dict(access_revision=uuid4()), dict(expected_revision=2), dict(version=self.j.version + 1)):
            with self.assertRaises(Problem) as error:
                self.read_state(view, **changes)
            self.assertEqual(error.exception.status, 409)
        for payload in (dict(view, scan_snapshot_id=self.browser), {"view": True}, {"view": "other"}):
            with self.assertRaises(Problem) as error:
                self.read_state(payload)
            self.assertEqual(error.exception.status, 422)

    def test_hidden_location_cannot_contribute_any_endpoint_id_count_or_digest(self):
        edge = self.edge()
        for hidden in (self.browser, self.b, self.c, self.d, edge):
            with self.subTest(hidden=hidden):
                self.j.hidden = {hidden}
                scoped = self.view()
                self.j.hidden.add(edge)
                self.assertEqual(scoped, self.view())
                payload = json.loads(scoped["payload"])
                self.assertEqual([n["id"] for n in payload["nodes"]], [self.a])
                self.assertEqual(payload["edges"], [])
                self.assertFalse(payload["partial"])
                self.assertNotIn(hidden, json.dumps(rel.dispatch(self.j, "relation_options", {})))
                with self.assertRaises(Problem):
                    rel.require_visible(self.j, edge)
        for hidden in (self.selection, self.a):
            self.j.hidden = {hidden}
            with self.assertRaises(Problem):
                self.view()

    def test_other_selection_cannot_supply_endpoints_or_citations(self):
        outsider = self.cite(0, 5)
        with self.assertRaises(Problem):
            self.edge(target=outsider)
        with self.assertRaises(Problem):
            self.edge(citations=[dict(id=outsider, stance="unresolved")])
        another = self.write("select", label="Elsewhere", node_ids=[self.a, self.b, self.c, self.d])
        self.edge(selection_id=another)
        self.assertEqual(json.loads(self.view()["payload"])["edges"], [])
        self.assertNotIn(another, self.view()["payload"])

    def test_exact_payload_and_envelope_are_separately_bound(self):
        self.edge()
        result = self.view()
        self.assertEqual(result["reportSha256"], sha256(result["payload"].encode()).hexdigest())
        self.assertEqual(result, self.verify(result))
        for pin in ("reportSha256", "report_sha256"):
            with self.assertRaises(Problem):
                self.verify(result, **{pin: "0" * 64})
        with self.assertRaises(Problem):
            self.verify(result, radius=2)
        self.j.links.access_revision = uuid4()
        self.assertEqual(self.view()["reportSha256"], result["reportSha256"])
        self.assertNotEqual(self.view()["report_sha256"], result["report_sha256"])
        with self.assertRaises(Problem):
            self.verify(result)
        result = self.view()
        self.j.version += 1
        with self.assertRaises(Problem):
            self.verify(result)

    def test_safe_integer_bounds_invalid_filter_and_date(self):
        self.j.version = 2**53 - 1
        self.view()
        self.j.version += 1
        with self.assertRaises(Problem):
            self.view()
        self.j.version = 1
        for value in (-1, 0, 5, True, 1.0, 2**53):
            with self.subTest(value=value), self.assertRaises(Problem):
                self.view(radius=value)
        with self.assertRaises(Problem):
            self.view(predicate="unspecified")
        with self.assertRaises(Problem):
            self.edge(valid_from="2026-12-26T12:00:00Z", valid_until="2026-12-26T11:00:00Z")
        with self.assertRaises(Problem):
            self.cite(0, 4)

    def test_supersession_filter_and_unresolved_without_fabricated_target(self):
        first = self.edge()
        second = self.edge(previous_id=first, status="disputed")
        unresolved = self.edge(target=None)
        with self.assertRaises(Problem):
            self.edge(target=None, status="confirmed")
        with self.assertRaises(Problem):
            self.edge(previous_id=first, predicate="contains")
        payload = json.loads(self.view(status="disputed")["payload"])
        self.assertNotIn(first, json.dumps(payload))
        self.assertEqual(payload["edges"][0]["revision"], 2)
        self.assertEqual(payload["edges"][0]["id"], second)
        self.j.hidden = {first}
        available = json.loads(self.view()["payload"])["edges"]
        self.assertEqual([row["id"] for row in available], [unresolved])
        self.assertIsNone(available[0]["target"])

    def test_cycle_and_citation_is_not_a_shortcut(self):
        first = self.edge()
        second = self.edge(source=self.b, target=self.c)
        third = self.edge(source=self.c, target=self.d)
        fourth = self.edge(source=self.d, target=self.b)
        one = json.loads(self.view()["payload"])
        self.assertTrue(one["partial"])
        self.assertEqual([r["id"] for r in one["edges"]], [first])
        three = json.loads(self.view(radius=3)["payload"])
        self.assertFalse(three["partial"])
        self.assertEqual({r["id"] for r in three["edges"]}, {first, second, third, fourth})

    def test_only_one_successor_even_when_newer_review_is_hidden(self):
        first = self.edge()
        second = self.edge(previous_id=first, status="confirmed")
        options = rel.dispatch(self.j, "relation_options", {})["selections"][0]
        self.assertEqual(options["edge_ids"], [first, second])
        self.assertEqual(options["head_ids"], [second])
        for masked in (set(), {second}):
            self.j.hidden = masked
            with self.assertRaises(Problem) as rejected:
                self.edge(previous_id=first, status="disputed")
            self.assertEqual(rejected.exception.code, "review_unavailable")
        options = rel.dispatch(self.j, "relation_options", {})["selections"][0]
        self.assertEqual(options["edge_ids"], [first])
        self.assertEqual(options["head_ids"], [first])
        with self.assertRaises(Problem):
            self.view(edge_id=second)

    def test_recovery_rejects_a_fork_even_with_individually_valid_proofs(self):
        first = self.edge()
        self.edge(previous_id=first)
        rel.validate_records(self.j)
        key = uuid4()
        _, fork = rel._Graph(self.j).build(str(key), "declaration",
                                           dict(self.declaration, previous_id=first, status="disputed"))
        self.j.add("declaration", fork, key)
        with self.assertRaises(Problem):
            rel.validate_records(self.j)

    def test_lookup_bound_to_one_edge_selection_and_current_citation_visibility(self):
        first = self.edge(citations=[dict(id=self.c, stance="support")])
        second = self.edge(previous_id=first)
        current = self.view(edge_id=first, root=self.d)
        body = json.loads(current["payload"])
        self.assertEqual(body["query"]["edge_id"], first)
        self.assertEqual([edge["id"] for edge in body["edges"]], [first])
        self.assertEqual({node["id"] for node in body["nodes"]}, {self.a, self.b, self.c})
        self.assertEqual(current, self.verify(current, edge_id=first, root=self.d))
        with self.assertRaises(Problem):
            self.verify(current, edge_id=second, root=self.d)
        with self.assertRaises(Problem):
            self.view(edge_id=first, predicate="references")
        other = self.write("select", label="Other", node_ids=[self.a, self.b, self.c, self.d])
        with self.assertRaises(Problem):
            self.view(selection_id=other, edge_id=first)
        self.j.hidden = {self.c}
        with self.assertRaises(Problem):
            self.view(edge_id=first)
        self.assertEqual(rel.dispatch(self.j, "relation_options", {})["selections"][0]["edge_ids"], [])

    def test_oversized_escaped_citations_cannot_make_a_single_edge_unreachable(self):
        self.browser = self.j.add("browser", browser_import.parse_submission(
            dict(kind="text", name="quotes.txt", content='"' * 4096, retain_bodies=False)))
        ids = [self.cite(0, 4096) for _ in range(8)]
        scope = self.write("select", label="Quotes", node_ids=[self.a, self.b, *ids])
        with self.assertRaises(Problem) as rejected:
            self.edge(selection_id=scope, citations=[dict(id=key, stance="support") for key in ids])
        self.assertEqual(rejected.exception.code, "relation_size")

    def test_payload_budget_never_truncates_an_individual_passage(self):
        self.browser = self.j.add("browser", browser_import.parse_submission(
            dict(kind="text", name="large.txt", content="x" * 4096, retain_bodies=False)))
        ids = [self.cite(0, 4096) for _ in range(20)]
        scope = self.write("select", label="Large", node_ids=[self.a, self.b, *ids])
        for key in ids:
            self.edge(selection_id=scope, citations=[dict(id=key, stance="support")])
        raw = self.view(selection_id=scope)["payload"]
        self.assertLessEqual(len(raw.encode()), 65536)
        result = json.loads(raw)
        self.assertIn("bytes", result["reasons"])
        self.assertTrue(result["partial"])
        self.assertTrue(all(len(item["text"]) == 4096 for item in result["nodes"] if "text" in item))
        options = rel.dispatch(self.j, "relation_options", {})["selections"][-1]
        last = options["edge_ids"][-1]
        self.assertNotIn(last, raw)
        direct = json.loads(self.view(selection_id=scope, edge_id=last)["payload"])
        self.assertEqual([edge["id"] for edge in direct["edges"]], [last])
        self.assertFalse(direct["partial"])

    def test_archived_and_modified_sources_and_recovery(self):
        self.edge()
        with self.assertRaises(Problem):
            rel.require_removable(self.j, self.browser)
        self.j.rows[self.browser]["archived"] = True
        self.assertEqual(json.loads(self.view()["payload"])["edges"], [])
        rel.validate_records(self.j)
        self.j.rows[self.browser]["archived"] = False
        self.j.rows[self.browser]["data"]["text"] = "Café café"
        self.assertEqual(json.loads(self.view()["payload"])["edges"], [])
        with self.assertRaises(Problem):
            rel.validate_records(self.j)

    def test_restore_refuses_unsupported_or_reordered_records_and_extra_fields(self):
        self.edge()
        self.j.rows[self.selection]["seq"] = 1
        with self.assertRaises(Problem):
            rel.validate_records(self.j)
        self.j.rows[self.selection]["seq"] = 6
        self.j.rows[self.a]["data"]["schema_version"] = 2
        with self.assertRaises(Problem):
            rel.validate_records(self.j)
        with self.assertRaises(Problem):
            self.edge(extra=True)

    def test_replacing_a_valid_anchor_under_an_existing_identity_breaks_selection_pin(self):
        graph = rel._Graph(self.j)
        request = {**self.j.rows[self.c]["data"]["request"], "start_byte": 6, "end_byte": 11}
        _, replacement = graph.build(self.c, "anchor", request)
        self.j.rows[self.c]["data"] = replacement
        rel.require_visible(self.j, self.c)
        with self.assertRaises(Problem):
            self.view()
        with self.assertRaises(Problem):
            rel.validate_records(self.j)

    def test_controlled_exchange_must_have_exact_example_receipt_and_content(self):
        receipt = dict(version=example.VERSION, sha256=example.SHA256, events=list(example.EVENTS),
                       browser_time_us=1, started_at="2026-12-26T12:00:00+00:00", duration_ms=32, clean=True)
        controlled = journal.observation(receipt)
        session = self.j.add("browser", controlled)
        anchor = self.write("anchor", kind="browser", id=session, sequence=1,
                            start_byte=0, end_byte=len(example.PAGE))
        rel.require_visible(self.j, anchor)
        with self.assertRaises(Problem):
            self.write("anchor", kind="browser", id=session, sequence=2, start_byte=0, end_byte=1)
        controlled["exchanges"][0]["body"] = "forged"
        with self.assertRaises(Problem):
            rel.require_visible(self.j, anchor)

    def test_link_calls_authoritative_resolver_and_drops_lost_location(self):
        passage = Mock(text="Café", start_byte=6, end_byte=11, original_name="example.html",
                       passage_sha256=sha256("Café".encode()).hexdigest(),
                       association_id=uuid4(), sha256="a" * 64)
        passage.model_dump.return_value = {"text": passage.text}
        self.j.links.detail = Mock(return_value=SimpleNamespace(page=passage))
        link = uuid4()
        anchor = self.write("anchor", kind="link", id=str(link), side="page")
        self.j.links.detail.assert_called_once_with(link)
        rel.require_visible(self.j, anchor)
        self.j.links.detail.side_effect = lambda _: unavailable()
        with self.assertRaises(Problem):
            rel.require_visible(self.j, anchor)

    def test_scan_rechecked_against_exact_snapshot_and_finding_bytes(self):
        snapshot, member, finding = self.j.add("snapshot", {}), str(uuid4()), str(uuid4())
        data = dict(snapshot_id=snapshot, findings=[dict(id=finding, member_id=member, start_byte=0,
                    end_byte=1, passage_sha256=sha256(b"*").hexdigest())])
        scan = self.j.add("scan", data)
        manifest = dict(manifest_sha256="c" * 64, members=[dict(id=member, path="case.py",
                        origin_sha256="a" * 64, association_id=str(uuid4()), encoding="utf-8")])
        tree = Mock()
        tree.content_for.return_value = b"*"
        with patch.object(rel.source_links, "load", return_value=(manifest, None, tree)), \
                patch.object(rel.source_links, "_checked_scan") as check:
            pin = self.write("anchor", kind="finding", id=scan, finding_id=finding)
            check.assert_called_once_with(self.j, data)
            second = self.write("anchor", kind="member", id=snapshot, member_id=member, start_byte=0, end_byte=1)
            rel.validate_records(self.j)
            tree.content_for.return_value = b"x"
            for key in (pin, second):
                with self.assertRaises(Problem):
                    rel.require_visible(self.j, key)
            self.j.hidden = {snapshot}
            with self.assertRaises(Problem):
                rel.require_visible(self.j, pin)

    def test_ref_and_declaration_ceiling_and_deadline(self):
        with self.assertRaises(Problem):
            self.edge(citations=[dict(id=self.c, stance="support")] * 9)
        with patch.object(rel.limits, "MAX_DECLARATIONS", 1):
            self.edge()
            with self.assertRaises(Problem):
                self.edge()
        with patch.object(rel.time, "monotonic", side_effect=[0.0, 5.0]), self.assertRaises(Problem) as exc:
            self.view()
        self.assertEqual(exc.exception.code, "relations_timeout")
