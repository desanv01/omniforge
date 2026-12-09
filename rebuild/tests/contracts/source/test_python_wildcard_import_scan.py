"""Invented source snapshots for the passive wildcard-import review rule."""

from dataclasses import replace
from hashlib import sha256
import json
import unittest

from packages.contracts.evidence.models import Provenance
from packages.contracts.source import coverage, coverage_location, python_structure, snapshot as source
from packages.contracts.source import python_wildcard_import_scan as scanner


def fixture(body, *, path="selected.py", revision="capture-a"):
    members = ((path, body), ("other.py", b"from other_fixture import *\n"))
    request = source.SourceTreeRequest(Provenance(source_system="synthetic", source_entity="source_tree",
        source_id="fixture", source_revision=revision, migration_version="v1"), tuple(source.SourceFileInput(
        name, data, sha256(data).hexdigest(), len(data)) for name, data in members))
    admitted = source.build_source_snapshot(request)
    options = dict(expected_snapshot_sha256=admitted.snapshot_sha256, path=path,
                   member_sha256=sha256(body).hexdigest(), member_bytes=len(body),
                   ruleset_version=scanner.RULESET_VERSION, expected_ruleset_sha256=scanner.RULESET_SHA256,
                   case_id="11111111-1111-4111-8111-111111111111", scope_id="invented-review")
    return request, options


def scan(body, **fixture_options):
    request, options = fixture(body, **fixture_options)
    return scanner.scan_python_wildcard_imports(request, **options)


class PythonWildcardImportScanTests(unittest.TestCase):
    def test_exact_original_ranges_with_multibyte_crlf_and_continuation(self):
        first = b"from fixture_a import *"
        second = b"from .fixture_b import \\\r\n    *"
        data = b"\xc3\xa9 = 1; " + first + b"\r\n" + second + b"\r\n"
        request, options = fixture(data)
        result = scanner.scan_python_wildcard_imports(request, **options)
        self.assertEqual((result.outcome, result.scanned_range), ("findings", (0, len(data))))
        self.assertEqual(result.ruleset_sha256, scanner.RULESET_SHA256)
        selected = next(row for row in result.ledger.rows if row.path == options["path"])
        self.assertEqual(tuple(data[ref.start:ref.end] for ref in selected.references), (first, second))
        for reference, observation in zip(selected.references, result.observations, strict=True):
            evidence = observation.evidence[0]
            self.assertEqual((evidence.start, evidence.end, evidence.sha256),
                             (reference.start, reference.end, options["member_sha256"]))
            self.assertEqual(observation.status, "suspected")
            self.assertEqual(observation.observed_revision, options["expected_snapshot_sha256"])
            receipt = coverage_location.resolve_covered_range(request,
                expected_snapshot_sha256=options["expected_snapshot_sha256"],
                expected_coverage_sha256=result.ledger.coverage_sha256, method=result.ledger.method,
                rows=result.ledger.rows, locator=coverage_location.RangeLocator(
                    reference.path, reference.member_sha256, reference.member_bytes, reference.start, reference.end))
            self.assertEqual(receipt.range_sha256, sha256(data[reference.start:reference.end]).hexdigest())
        other = next(row for row in result.ledger.rows if row.path == "other.py")
        self.assertEqual((other.status, other.references), ("unreported", ()))

    def test_nonmatches_and_supplied_empty_member(self):
        for data in (b"", b"# from fixture import *\nvalue = 'from fixture import *'\n",
                     b"from fixture import (\n    name,  # *\n)\nnumber = 3 * 7\n"):
            with self.subTest(data=data):
                result = scan(data)
                self.assertEqual((result.outcome, result.scanned_range, result.observations),
                                 ("no_match", (0, len(data)), ()))

    def test_unsupported_and_failed_members_have_no_scanned_range(self):
        for data, path, outcome, reason, status in (
            (b"from fixture import *\n", "selected.txt", "unsupported", "unsupported_member", "unsupported"),
            (b"\xff", "selected.py", "unsupported", "unsupported_encoding", "unsupported"),
            (b"from fixture import *\nPRIVATE_INVENTED = (\n", "selected.py", "incomplete", "invalid_syntax", "failed"),
            (b"#" * (python_structure.MAX_MEMBER_BYTES + 1), "selected.py", "incomplete", "structure_limit", "skipped"),
        ):
            with self.subTest(path=path, reason=reason):
                result = scan(data, path=path)
                self.assertEqual((result.outcome, result.reason, result.scanned_range, result.observations),
                                 (outcome, reason, None, ()))
                row = next(row for row in result.ledger.rows if row.path == path)
                self.assertEqual((row.status, row.references), (status, ()))
                self.assertNotIn("PRIVATE_INVENTED", json.dumps(result.metadata()))

    def test_finding_limit_does_not_report_prefix_or_negative(self):
        line = b"from example import *\n"
        maximum = coverage.MAX_REFERENCES_PER_ROW
        self.assertEqual(len(scan(line * maximum).observations), maximum)
        excess = scan(line * (maximum + 1))
        self.assertEqual((excess.outcome, excess.reason, excess.scanned_range, excess.observations),
                         ("incomplete", "finding_limit", None, ()))
        self.assertTrue(all(not row.references for row in excess.ledger.rows))

    def test_snapshot_and_ruleset_admission_are_independent(self):
        request, options = fixture(b"from example import *\n")
        for replacement, code in (({"ruleset_version": "v2"}, "unsupported_ruleset"),
                                  ({"expected_ruleset_sha256": "0" * 64}, "ruleset_mismatch"),
                                  ({"expected_snapshot_sha256": "0" * 64}, "stale_snapshot"),
                                  ({"member_sha256": "0" * 64}, "invalid_member_context"),
                                  ({"member_bytes": 7}, "invalid_member_context"),
                                  ({"case_id": "bad-id"}, "invalid_finding_scope")):
            with self.subTest(code=code), self.assertRaisesRegex(scanner.PythonWildcardImportScanError, f"^{code}$"):
                scanner.scan_python_wildcard_imports(request, **dict(options, **replacement))
        tampered = replace(request, files=(replace(request.files[0], content=b"x" * options["member_bytes"]), request.files[1]))
        with self.assertRaisesRegex(scanner.PythonWildcardImportScanError, "^invalid_snapshot$") as caught:
            scanner.scan_python_wildcard_imports(tampered, **options)
        self.assertIsNone(caught.exception.__context__)

    def test_results_are_deterministic_and_bind_revision_without_source_text(self):
        data = b"from PRIVATE_MODULE_NAME import *\nraise RuntimeError('PRIVATE_BODY')\n"
        first = scan(data)
        self.assertEqual(first.metadata(), scan(data).metadata())
        self.assertNotEqual(first.observations[0].identity, scan(data, revision="capture-b").observations[0].identity)
        self.assertNotIn("PRIVATE_MODULE_NAME", json.dumps(first.metadata()))
        self.assertNotIn("PRIVATE_BODY", repr(first))


if __name__ == "__main__":
    unittest.main()
