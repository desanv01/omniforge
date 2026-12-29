import unittest

from infra.core import release_gate as gate
from infra.core.workbench_qualification import coverage


class NoticeInventory(unittest.TestCase):
    def setUp(self):
        digest = "a" * 64
        name = digest + ".txt"
        dist = ".venv/Lib/site-packages/sample.dist-info/LICENSE"
        self.files = {"notices/" + name: digest, "rebuild/" + dist: digest}
        sample = dict(origin="locked", role="dependency", notices=[name])
        self.rows = dict(go_runtime=[name], go={"module": sample}, cargo={"crate": dict(sample, notices=[])},
                         web_lock={"installed": sample, "other": dict(installed=False, notices=[])},
                         python={"sample": dict(sample, notices=[dict(name=dist, sha256=digest)])})

    def test_unresolved_coverage_is_explicit(self):
        report = coverage(self.rows, self.files)
        self.assertEqual(report["cargo"]["missing_notices"], 1)
        self.assertEqual(report["web_lock"]["lock_only"], 1)
        self.assertEqual(report["web_lock"]["missing_notices"], 0)
        self.assertEqual(report["python"]["missing_provenance"], 0)

    def test_metadata_cannot_claim_runtime_executable_as_a_notice(self):
        sample = self.rows["python"]["sample"]
        sample["role"] = " "
        self.assertEqual(coverage(self.rows, self.files)["python"]["missing_provenance"], 1)
        sample["notices"][0]["name"] = ".venv/Scripts/python.exe"
        self.files["rebuild/.venv/Scripts/python.exe"] = "a" * 64
        with self.assertRaises(gate.Blocked):
            coverage(self.rows, self.files)

    def test_no_missing_or_foreign_notice_reference(self):
        for key in self.files:
            with self.assertRaises(gate.Blocked):
                coverage(self.rows, {**self.files, key: "f" * 64})
        self.rows["go_runtime"] = ["../notice.txt"]
        with self.assertRaises(gate.Blocked):
            coverage(self.rows, self.files)
