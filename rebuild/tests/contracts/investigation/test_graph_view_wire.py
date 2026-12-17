"""Freeze the exact traversal bytes emitted through the authorized graph service."""

import argparse
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import unittest
from unittest.mock import patch
from uuid import UUID

from infra.investigation import authorized_graph_traversal as service
from tests.contracts.investigation import test_graph_catalog as fixtures


FIXTURE = Path(__file__).resolve().parents[2] / "fixtures" / "investigation" / "graph-view-wire.json"


def produce_fixture():
    owner = fixtures.CatalogTests()
    try:
        with patch.object(fixtures, "uuid4", side_effect=(UUID(int=31), UUID(int=32))):
            owner.setUp()
        graph = owner.fixture
        owner.declarations = (
            graph.edge(1, subject=graph.node(0, "case")),
            graph.edge(2, 1, 2, mode="inferred"),
        )
        head = owner.publish()

        def run(visibility, radius):
            def observe(query):
                allowed = (
                    query.principal_id == str(owner.principal.principal_id)
                    and query.token_digest == owner.principal.token_digest
                    and query.case_id == owner.case
                    and query.head_sha256 == head.receipt_sha256
                    and query.selection_sha256 == owner.selection.identity
                    and query.grant_sha256 == "b" * 64
                    and query.access_revision == 1
                )
                return service.CurrentVisibility(query.identity, True, allowed, visibility, 100, 2000)

            report = service.traverse_authorized_graph(
                enabled=True, store=owner.catalog, principal=owner.principal, case_id=owner.case,
                expected_head_sha256=head.receipt_sha256, expected_selection_sha256=owner.selection.identity,
                grant_sha256="b" * 64, access_revision=1, deadline_ms=1000, observe_catalog=owner.observe,
                observe_visibility=observe, now_ms=lambda: 100, start=graph.node(0, "case"),
                direction="outgoing", modes=("declared", "inferred"), radius=radius, node_limit=64, edge_limit=64,
            )
            raw = report.traversal.metadata_json
            return {
                "raw": raw.decode("ascii"),
                "authorizedReportSha256": report.report_sha256,
                "context": {
                    "session": "synthetic-graph-wire",
                    "caseId": owner.case,
                    "selectionSha256": report.selection_sha256,
                    "visibilitySha256": report.visibility_sha256,
                    "accessRevision": report.access_revision,
                    "reportSha256": sha256(raw).hexdigest(),
                },
            }

        scenarios = {
            "complete": run(owner.visibility, 4),
            "capped": run(owner.visibility, 1),
            "hidden": run(replace(owner.visibility, location_ids=()), 4),
        }
        owner.declarations = (replace(owner.declarations[0], revision=2**53),)
        head = owner.publish(generation=2, previous=head.receipt_sha256)
        scenarios["wideRevision"] = run(owner.visibility, 4)
        owner.tearDown()
    finally:
        owner.doCleanups()
    return (json.dumps(scenarios, indent=2, ensure_ascii=True, sort_keys=True) + "\n").encode("ascii")


class GraphViewWireTests(unittest.TestCase):
    def test_frozen_fixture_matches_actual_authorized_graph_bytes(self):
        produced = produce_fixture()
        self.assertEqual(produced, FIXTURE.read_bytes().replace(b"\r\n", b"\n"))
        cases = json.loads(produced)
        for name, expected in (("complete", "complete"), ("capped", "incomplete"), ("hidden", "complete_empty")):
            with self.subTest(name=name):
                self.assertEqual(json.loads(cases[name]["raw"])["status"], expected)
        self.assertEqual(json.loads(cases["wideRevision"]["raw"])["steps"][0]["revision"], 2**53)
        for case in cases.values():
            self.assertNotEqual(case["context"]["reportSha256"], case["authorizedReportSha256"])
        for private in (b"node0.txt", b"origin-0", b"a" * 64):
            self.assertNotIn(private, produced)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    with parser.parse_args().output.open("xb") as output:
        output.write(produce_fixture())
