import unittest
from uuid import uuid4

from packages.contracts.investigation.evidence_tools import (
    InspectRun, InvalidToolArguments, ListCaseArtifacts, MAX_RANGE_BYTES,
    ReadEvidenceRange, SearchCase, parse_tool_arguments, supported_tool_schemas,
)


class EvidenceToolArgumentsTests(unittest.TestCase):
    def setUp(self):
        self.identifier = str(uuid4())
        self.range = {"association_id": self.identifier, "expected_sha256": "a" * 64,
                      "start_byte": 0, "end_byte": MAX_RANGE_BYTES}

    def invalid(self, name, value):
        with self.assertRaises(InvalidToolArguments) as caught:
            parse_tool_arguments(name, value)
        self.assertEqual(caught.exception.code, "invalid_tool_arguments")
        self.assertEqual(str(caught.exception), "Invalid evidence tool arguments.")

    def test_four_typed_requests_and_defaults(self):
        self.assertIsInstance(parse_tool_arguments("list_case_artifacts", {}), ListCaseArtifacts)
        self.assertEqual(parse_tool_arguments("list_case_artifacts", {}).limit, 25)
        read = parse_tool_arguments("read_evidence_range", self.range)
        self.assertIsInstance(read, ReadEvidenceRange)
        self.assertEqual(str(read.association_id), self.identifier)
        self.assertEqual(read.end_byte, MAX_RANGE_BYTES)
        self.assertIsInstance(parse_tool_arguments("inspect_run", {"run_id": self.identifier}), InspectRun)
        search = parse_tool_arguments("search_case", {"query": "  a.*[b] Ω😀  ", "limit": 100, "cursor": "YWJjZA=="})
        self.assertIsInstance(search, SearchCase)
        self.assertEqual(search.query, "  a.*[b] Ω😀  ")

    def test_authority_and_unknown_fields_rejected_for_every_tool(self):
        samples = {"list_case_artifacts": {}, "read_evidence_range": self.range,
                   "search_case": {"query": "test"}, "inspect_run": {"run_id": self.identifier}}
        for name, sample in samples.items():
            for field in ("case_id", "principal_id", "role", "token", "scope", "command", "unknown"):
                with self.subTest(name=name, field=field):
                    self.invalid(name, {**sample, field: "private-untrusted-value"})

    def test_ranges_hashes_and_ids_fail_closed(self):
        for change in ({"start_byte": -1}, {"end_byte": 0}, {"start_byte": 2, "end_byte": 2},
                       {"start_byte": 3, "end_byte": 2}, {"end_byte": MAX_RANGE_BYTES + 1},
                       {"start_byte": True}, {"end_byte": "5"}, {"end_byte": 2**63},
                       {"expected_sha256": "A" * 64}, {"expected_sha256": "a" * 64 + "\n"},
                       {"association_id": "not-a-uuid"}, {"association_id": self.identifier.upper()},
                       {"association_id": self.identifier.replace("-", "")}):
            with self.subTest(change=change):
                self.invalid("read_evidence_range", {**self.range, **change})
        self.invalid("read_evidence_range", {"association_id": self.identifier})
        for value in (True, 17, "invalid", self.identifier.upper()):
            self.invalid("inspect_run", {"run_id": value})

    def test_paging_and_literal_search_bounds(self):
        for name in ("list_case_artifacts", "search_case"):
            base = {"query": "literal"} if name == "search_case" else {}
            for limit in (0, 101, True, 1.5, "25"):
                self.invalid(name, {**base, "limit": limit})
            for cursor in ("", "x" * 101, "a\n", "a/b", "a===", 12):
                self.invalid(name, {**base, "cursor": cursor})
        for query in ("", "  ", "x" * 257, "a\x00b", "a\nb", "\ud83d\ude00", 12, True):
            self.invalid("search_case", {"query": query})
        self.assertEqual(len(parse_tool_arguments("search_case", {"query": "x" * 256}).query), 256)
        self.invalid("search_case", {"query": "literal", "regex": True})

    def test_unknown_operation_and_safe_errors(self):
        for name in ("shell", "search", "READ_EVIDENCE_RANGE", None, [], 5):
            self.invalid(name, {"secret": "private-value"})
        for value in (None, "{}", [], True):
            self.invalid("list_case_artifacts", value)

    def test_closed_schemas_and_fresh_schema_results(self):
        schemas = supported_tool_schemas()
        self.assertEqual([s["name"] for s in schemas],
                         ["list_case_artifacts", "read_evidence_range", "search_case", "inspect_run"])
        for entry in schemas:
            self.assertFalse(entry["parameters"]["additionalProperties"])
            self.assertNotIn("case_id", entry["parameters"]["properties"])
        schemas[0]["parameters"]["properties"].clear()
        self.assertIn("limit", supported_tool_schemas()[0]["parameters"]["properties"])


if __name__ == "__main__":
    unittest.main()
