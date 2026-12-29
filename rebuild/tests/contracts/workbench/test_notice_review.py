from hashlib import sha256
import json
from pathlib import Path
import tempfile
import unittest

from infra.core.notice_review import attach


class NoticeReview(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.package = self.root / "candidate"
        self.notices = self.package / "notices"
        self.notices.mkdir(parents=True)
        self.review = self.root / "review.json"
        self.target = self.package / "dependencies.json"
        self.text = b"Synthetic notice\n"
        self.digest = sha256(self.text).hexdigest()
        self.source = self.root / (self.digest + ".txt")
        self.source.write_bytes(self.text)
        inputs = {}
        for name in ("LICENSE", "web/package-lock.json", "rebuild/apps/desktop/Cargo.lock", "go.sum"):
            path = self.package / name
            path.parent.mkdir(exist_ok=True, parents=True)
            path.write_bytes(name.encode())
            inputs[name] = sha256(name.encode()).hexdigest()
        bundled = dict(version="2", integrity="sample", notices=[], installed=True)
        absent = dict(version="1", notices=[], installed=False)
        other = dict(notices=[], version="3")
        self.deps = dict(web_lock=dict(first=bundled, second=absent), cargo={}, python={},
                         go=dict(third=other), external={"image": "example"})
        self.target.write_bytes(json.dumps(self.deps).encode())
        doc = dict(sha256=self.digest, source="synthetic archive")
        self.row = dict(group="web_lock", key="first", entry=bundled, reason="compiled",
                        open="", documents=[doc, doc])
        self.data = dict(schema=1, inputs=inputs, external=self.deps["external"], components=[
            self.row, dict(group="go", key="third", entry=other, reason="linked",
                           open="Need upstream text", documents=[])],
            lock_only=[dict(group="web_lock", key="second", entry=absent, reason="optional")])

    def apply(self, pin=None):
        self.review.write_bytes(json.dumps(self.data).encode())
        return attach(self.package, self.review, pin or sha256(self.review.read_bytes()).hexdigest())

    def refused(self, pin=None):
        original = self.target.read_bytes()
        existing = list(self.notices.iterdir())
        with self.assertRaises(ValueError):
            self.apply(pin)
        self.assertEqual(self.target.read_bytes(), original)
        self.assertEqual(list(self.notices.iterdir()), existing)
        self.assertFalse((self.package / "notice-review.json").exists())

    def test_offline_attachments_keep_unresolved_and_lock_only_separate(self):
        report = self.apply()
        self.assertEqual(report["distribution"], "held")
        self.assertEqual([r["key"] for r in report["unresolved"]], ["third"])
        self.assertEqual(report, json.loads((self.package / "notice-review.json").read_bytes()))
        self.assertEqual((self.notices / self.source.name).read_bytes(), self.text)
        self.deps["web_lock"]["first"]["notices"] = [self.source.name]
        self.assertEqual(json.loads(self.target.read_bytes()), self.deps)
        with self.assertRaises(FileExistsError):
            self.apply()

    def test_refuse_stale_or_unpinned_evidence(self):
        self.refused("f" * 64)
        self.row["entry"]["version"] = "3"
        self.refused()
        self.row["entry"]["version"] = "2"
        self.row["entry"]["integrity"] = "new"
        self.refused()

    def test_reject_inventory_drift(self):
        self.data["components"].append(self.row)
        self.refused()
        self.data["components"].pop()
        self.data["lock_only"].clear()
        self.refused()

    def test_lock_only_cannot_hide_installed(self):
        self.data["lock_only"].append(self.data["components"].pop(0))
        self.refused()

    def test_reject_corrupt_source_or_existing_attachment(self):
        self.source.write_bytes(b"changed")
        self.refused()
        self.source.write_bytes(self.text)
        (self.notices / self.source.name).write_bytes(b"changed")
        self.refused()

    def test_reject_unsafe_digest_or_unexplained_gap(self):
        self.row["documents"][0]["sha256"] = "../untrusted"
        self.refused()
        self.row["documents"] = []
        self.refused()

    def test_refuse_different_lock_or_external_image(self):
        self.data["external"]["image"] = "changed"
        self.refused()
        self.data["external"]["image"] = "example"
        (self.package / "web/package-lock.json").write_bytes(b"different")
        self.refused()
