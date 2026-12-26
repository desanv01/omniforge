"""Offline v3 framing and actual base codecs over invented case evidence."""
from copy import deepcopy
from datetime import datetime, timezone
from hashlib import sha256
import json
from unittest import TestCase
from unittest.mock import patch
from uuid import UUID

from services.api import case_package
from services.api.contracts import ArtifactAssociation, Case
from services.api.defense import archive, recovery, store
from services.api.defense.engine_inputs import digest, encoded


def hexdigest(data):
    return sha256(data).hexdigest()


def seal(data):
    data["sha256"] = digest({k: v for k, v in data.items() if k != "sha256"})
    return data


class RecoveryTests(TestCase):
    def setUp(self):
        now = datetime(2026, 12, 26, tzinfo=timezone.utc)
        case = Case(id=UUID(int=1), revision=2, title='Fictional "case" {[]}', objective="Verify the citation",
                    policy_profile_ref="local-read-only-v1", created_at=now, updated_at=now)
        original = "港 • observation\r\n".encode()
        pin = hexdigest(original)
        item = ArtifactAssociation(id=UUID(int=2), case_id=case.id, artifact_id=UUID(int=3),
            source_id=UUID(int=4), sha256=pin, bytes=len(original), original_name="invented.txt",
            media_type="text/plain", imported_at=now, publication_status="committed", revision=1)
        snapshot = case_package.Snapshot(case=case, origins=[item], notes=[])
        self.base = case_package.Package(snapshot, snapshot.manifest(), {pin: original})
        passage = dict(association_id=str(item.id), revision=1, start=0, end=3, sha256=pin,
                       passage_sha256=hexdigest(original[:3]), alias="E1")
        result = dict(outcome="answered", summary="First character", gaps=[], claims=[
            dict(text="This character appears.", supporting=["E1"], contradicting=[], uncertainty="Unknown context")])
        turn = dict(id=str(UUID(int=9)), thread_id=str(UUID(int=8)), parent_id=None, promoted=False,
            branch=False, role="investigator", question="What was observed?", status="completed",
            reason=None, pins=dict(passages=[passage], case_revision=2), result=result,
            usage=dict(input_tokens=12, output_tokens=5, cached_tokens=None), cost_micros=1,
            created_at=now.isoformat(), review=dict(decision="agree", text="Checked"))
        history = dict(version=1, case_id=str(case.id), threads=[
            dict(id=turn["thread_id"], title="First", archived=True, created_at=now.isoformat(),
                 updated_at=now.isoformat(), items=[turn])])
        self.with_history = case_package.Package(snapshot, snapshot.manifest(), self.base.blobs, history)
        stamp = store.timestamp(now)
        self.appendix = seal(dict(schema=archive.SCHEMA, case_id=str(case.id), case_revision=case.revision,
            entries=[], exposures=[dict(sha256=pin, first_action="range_read", first_at=stamp)],
            operations=[dict(id=str(UUID(int=20)), action="queue_kev_refresh", observed_state="canceled",
                             entry_id=None, updates=3, created_at=stamp, updated_at=stamp, abandoned=False)]))
        self.wire = recovery.encode(self.base, self.appendix)

    def assert_refused(self, data, **kwargs):
        with self.assertRaises(ValueError) as caught:
            recovery.decode(data, **kwargs)
        self.assertEqual(str(caught.exception), "Invalid v3 case package")
        self.assertIsNone(caught.exception.__context__)

    def rewrite(self, *, base=None, appendix=None, **edits):
        # Reseal the framing so the semantic validators must catch the error.
        if base is None:
            base = self.base.encode()
        if appendix is None:
            appendix = encoded(self.appendix)
        header = json.loads(self.wire)["header"]
        header.update(base_size=len(base), base_sha256=hexdigest(base),
                      appendix_size=len(appendix), appendix_sha256=hexdigest(appendix))
        header.update(edits)
        return recovery._line(header) + base + b',"appendix":' + appendix + b"}\n"

    def test_exact_v1_and_nonempty_v2_roundtrips_and_confirmation(self):
        for base in (self.base, self.with_history):
            history = base.history is not None
            original = base.encode()
            wire = recovery.encode(base, self.appendix)
            self.assertEqual(wire, recovery.encode_bytes(original, self.appendix, allow_history=history))
            self.assertTrue(wire.startswith(recovery.PREFIX))
            doc = json.loads(wire)
            self.assertEqual(doc["base"], json.loads(original))
            self.assertEqual(doc["appendix"], self.appendix)
            start = wire.index(b"\n") + 1
            self.assertEqual(wire[start:start+len(original)], original)
            self.assertEqual(doc["header_sha256"], digest(doc["header"]))
            buf = bytearray(wire)
            saved = recovery.decode(buf, allow_history=history)
            buf.clear()
            self.assertEqual(saved.package.encode(), original)
            self.assertEqual(saved.package.history, base.history)
            self.assertEqual(saved.appendix.raw, encoded(self.appendix))
            self.assertEqual(saved.base_sha256, hexdigest(original))
            self.assertEqual(recovery.encode(saved.package, json.loads(saved.appendix.raw)), wire)
            preview = saved.preview()
            self.assertEqual(preview.format, "omniforge-case-v3")
            self.assertEqual(preview.base_format, "omniforge-case-v2" if history else "omniforge-case-v1")
            self.assertEqual((preview.package_bytes, preview.base_bytes), (len(wire), len(original)))
            self.assertEqual(preview.appendix_sha256, hexdigest(saved.appendix.raw))
            self.assertEqual(preview.appendix_bytes, len(saved.appendix.raw))
            self.assertEqual((preview.defense_entries, preview.defense_exposures, preview.defense_operations),
                             (0, 1, 1))
            self.assertEqual(preview.contains_investigation_history, history)
            self.assertEqual((preview.sha256, preview.confirmation), (hexdigest(wire), hexdigest(wire)))
            self.assertEqual(preview.total_bytes, sum(map(len, base.blobs.values())))
            for key in (b"owner_id", b"key_hash", b"credential_generation", b"approval_digest", b"authority_pin"):
                self.assertNotIn(key, wire)

    def test_version_selection_and_history_opt_in(self):
        for package in (self.base, self.with_history):
            original = package.encode()
            self.assertEqual(case_package.decode(original, allow_history=True).encode(), original)
            self.assert_refused(original, allow_history=True)
        with self.assertRaises(ValueError):
            case_package.decode(self.wire, allow_history=True)
        with self.assertRaises(ValueError):
            recovery.encode_bytes(self.with_history.encode(), self.appendix)
        v2 = recovery.encode(self.with_history, self.appendix)
        self.assert_refused(v2)
        self.assert_refused(v2, allow_history=1)
        self.assert_refused(self.rewrite(base=self.with_history.encode()))
        self.assert_refused(self.rewrite(base=self.with_history.encode()), allow_history=True)
        self.assert_refused(self.rewrite(base_format="omniforge-case-v2"), allow_history=True)

    def test_truncation_trailing_bytes_and_mismatched_checksums(self):
        start = self.wire.index(b"\n")+1
        stop = start + len(self.base.encode())
        for n in (0, 1, start-1, start, stop-1, stop, stop+1, len(self.wire)-2, len(self.wire)-1):
            self.assert_refused(self.wire[:n])
        self.assert_refused(self.wire + b"\n")
        self.assert_refused(self.wire + self.wire)
        for i in (0, start-9, start+10, stop, stop+18):
            self.assert_refused(self.wire[:i] + b"!" + self.wire[i+1:])

    def test_noncanonical_unknown_duplicate_and_malformed_fields(self):
        for edits in (dict(expanded=True), dict(case_revision=True), dict(case_revision=3),
                      dict(case_id=str(UUID(int=7))), dict(base_size=True), dict(appendix_size=-1),
                      dict(base_sha256="0"*64), dict(base_size=case_package.MAX_PACKAGE+1),
                      dict(appendix_size=archive.MAX_APPENDIX+1)):
            self.assert_refused(self.rewrite(**edits))
        raw = encoded(self.appendix)
        for replacement in (b" " + raw, b'{"entries":[],' + raw[1:], b"["*60 + b"]"*60,
                            b"\xff", b"NaN", b'{"x":true}\n{}'):
            self.assert_refused(self.rewrite(appendix=replacement))
        self.assert_refused(self.wire.replace(b'"header":', b'"header": ', 1))
        self.assert_refused(self.wire.replace(b'"case_revision":2', b'"case_revision":2,"case_revision":2', 1))

    def test_outer_seal_cannot_replace_original_or_appendix_checks(self):
        data = deepcopy(self.appendix)
        data["operations"][0]["approval_digest"] = "f"*64
        self.assert_refused(self.rewrite(appendix=encoded(seal(data))))
        data = deepcopy(self.appendix)
        data["exposures"][0]["sha256"] = "b"*64
        self.assert_refused(self.rewrite(appendix=encoded(seal(data))))
        base = self.base.encode()
        index = base.index(b'":{'+b"\n", base.index(b'"originals"'))+3
        self.assert_refused(self.rewrite(base=base[:index]+b"X"+base[index+1:]))
        tampered = deepcopy(self.with_history)
        tampered.history["threads"][0]["items"][0]["pins"]["passages"][0]["passage_sha256"] = "a"*64
        with self.assertRaises(ValueError):
            recovery.encode(tampered, self.appendix)

    def test_limits_precede_decode_and_never_emit_partial_bytes(self):
        self.assertEqual(recovery.MAX_PACKAGE, 128 << 20)
        with patch.object(recovery, "MAX_PACKAGE", len(self.wire)-1):
            with patch.object(case_package, "decode", side_effect=AssertionError("decoded oversize wire")):
                self.assert_refused(self.wire)
            with self.assertRaises(ValueError):
                recovery.encode(self.base, self.appendix)
        with patch.object(recovery, "MAX_HEADER", 12):
            self.assert_refused(self.wire)
            with self.assertRaises(ValueError):
                recovery.encode(self.base, self.appendix)
