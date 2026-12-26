import copy
from datetime import datetime
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

from infra.migration import source6, source6_files as files, source6_schema as schema


class SchemaTests(unittest.TestCase):
    def test_mapping_is_complete_for_pinned_declarations(self):
        history = schema.history_register()
        self.assertEqual((len(history), sum(map(len, history.values()))), (64, 698))
        self.assertEqual(history["defensive_cases"], {
            "id": "identity", "finding_id": "reference", "created_at": "time", "payload": "case"})
        self.assertEqual(history["llm_profiles"]["api_key"], "authority")
        self.assertEqual(history["llm_profiles"]["api_key_hint"], "reentry")
        self.assertEqual(history["security_sources"]["config"], "sensitive")
        self.assertEqual(history["scheduler_state"]["value"], "authority")
        core = schema.field_register("core", "0019_workbench_sessions")
        self.assertEqual((len(core), sum(map(len, core.values()))), (54, 533))
        self.assertEqual(schema._types("core", "0019_workbench_sessions")
                         ["workbench_document_passages"]["terms"], "tsvector")
        self.assertEqual(core["provider_enrollments"]["credential_ref"], "reentry")
        self.assertEqual(core["case_grants"]["principal_id"], "authority")
        self.assertNotIn("workbench_tasks", schema.field_register("core", "0018_workbench_documents"))
        with self.assertRaises(ValueError):
            schema.field_register("core", "unknown")
        traffic = schema.field_register("traffic")
        self.assertEqual(traffic["exchange_bodies"]["resp_body"], "sensitive")
        self.assertEqual(traffic["ex_fts"]["content"], "derived")
        for store in history, core, traffic:
            self.assertLessEqual({p for table in store.values() for p in table.values()}, schema.POLICIES.keys())

    @staticmethod
    def history(optional=True):
        snap = schema._snapshot("postgresql", "history", "160000", None)
        objects = snap["objects"]
        objects["schemas"].append(["public", "", "", True])
        for table, fields in schema._types("history", None).items():
            if not optional and table in schema.CONDITIONAL:
                continue
            objects["tables"].append(["public", table, "", "r", "p", False, False])
            for pos, (field, kind) in enumerate(fields.items(), 1):
                objects["columns"].append(["public", table, field, kind, pos, True, None, "", ""])
        return snap

    def test_conditional_history_and_drift(self):
        base = self.history(False)
        complete = self.history()
        self.assertEqual(schema.assert_declarations(base)["tables"], 62)
        self.assertEqual(schema.assert_declarations(complete)["conditional"], ["llm_records", "llm_usage"])
        self.assertTrue(schema.compare_schema(base, copy.deepcopy(base))["matches"])
        self.assertEqual(schema.compare_schema(base, complete)["counts"]["tables"]["additional"], 2)
        changed = copy.deepcopy(base)
        changed["objects"]["columns"][0][2] = "renamed"
        diff = schema.compare_schema(base, changed)
        self.assertFalse(diff["matches"])
        self.assertEqual(diff["counts"]["columns"]["possible_renames"], 1)
        for index in range(3, 9):
            changed = copy.deepcopy(base)
            changed["objects"]["columns"][0][index] = "unexpected"
            self.assertFalse(schema.compare_schema(base, changed)["matches"])
        for group in ("constraints", "triggers", "indexes", "views", "sequences", "routines"):
            changed = copy.deepcopy(base)
            changed["objects"][group].append(["public", "t", "unexpected", "private"])
            diff = schema.compare_schema(base, changed)
            self.assertFalse(diff["matches"])
            self.assertNotIn("private", json.dumps(diff))
        changed = copy.deepcopy(base)
        changed["objects"]["columns"].append(changed["objects"]["columns"][0])
        with self.assertRaises(ValueError):
            schema.compare_schema(base, changed)

    def test_postgres_requires_consistent_read_only_capture(self):
        conn = MagicMock()
        cur = conn.cursor.return_value.__enter__.return_value
        for mode in ("on", "read committed"), ("off", "repeatable read"):
            cur.fetchone.return_value = (*mode, "160000")
            with self.assertRaises(ValueError):
                schema.postgres_snapshot(conn, store="history")
        cur.fetchone.return_value = ("on", "repeatable read", "160000")
        cur.fetchall.side_effect = self.history()["objects"].values()
        snap = schema.postgres_snapshot(conn, store="history")
        self.assertEqual(schema.assert_declarations(snap)["columns"], 698)

    def test_real_sqlite_metadata_drift(self):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        source = schema._read("traffic/traffic.go", schema._TRAFFIC)
        db.executescript(source.split("const indexSchema = ", 1)[1].split(chr(96))[1])
        digest = sha256(b"abc").hexdigest()
        db.execute("INSERT INTO exchanges(id,req_len,resp_len) VALUES ('A',1,3)")
        db.execute("INSERT INTO exchange_bodies(id,req_body,resp_blob) VALUES ('A',X'01',?)", (digest,))
        db.execute("INSERT INTO blob_refs VALUES (?,'A')", (digest,))
        db.commit()
        with self.assertRaises(ValueError):
            schema.sqlite_snapshot(db)
        db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN")
        base = schema.sqlite_snapshot(db)
        self.assertEqual(schema.assert_declarations(base)["columns"], 20)
        fileset = {f"_blobs/sha256/{digest[:2]}/{digest}.bin":
                   dict(kind="external_blob", bytes=3, sha256=digest)}
        self.assertEqual(files.traffic_inventory(db, base, fileset), {"inline": 1, "external": 1, "bytes": 4})
        with self.assertRaises(ValueError):
            files.traffic_inventory(db, base, {})
        db.rollback()
        db.execute("PRAGMA query_only=OFF")
        db.execute("UPDATE blob_refs SET exchange_id='B'")
        db.commit()
        db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN")
        with self.assertRaisesRegex(ValueError, "dangling"):
            files.traffic_inventory(db, base, fileset)
        db.rollback()
        db.execute("PRAGMA query_only=OFF")
        db.execute("CREATE VIEW unknown AS SELECT id FROM exchanges")
        db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN")
        diff = schema.compare_schema(base, schema.sqlite_snapshot(db))
        self.assertFalse(diff["matches"])
        self.assertEqual(diff["counts"]["views"]["additional"], 1)


class RowTests(unittest.TestCase):
    def test_exact_json_and_order(self):
        row = source6.synthetic_case_row(12, finding_id=5)
        raw = row["payload"].encode()
        row["payload"] = raw
        row["created_at"] = datetime.fromisoformat(row["created_at"])
        item = source6.case_item(row, scope="North", ordinal=2)
        self.assertEqual(item["data"]["payload"].encode(), raw)
        self.assertEqual(item["at"], "2026-12-27T01:02:03.123456+05:00")
        self.assertEqual(item["key"], "12")
        self.assertEqual(item["refs"], [{"kind": "finding", "key": "5", "revision": 1}])
        self.assertEqual(item["ordinal"], 2)

    def test_bad_envelope_or_unreviewed_payload(self):
        row = source6.synthetic_case_row(1)
        body = json.loads(row["payload"])
        for bad in (
            {"id": True}, {"id": -1}, {"created_at": "2026-02-30T00:00:00Z"},
            {"created_at": "2026-01-01T00:00:00"}, {"created_at": "2026-01-01T00:00:00.1234567Z"},
            {"unknown": "private"}, {"finding_id": 3}, {"payload": '{"title":"t",' + row["payload"][1:]},
            *({"payload": json.dumps(body | change)} for change in (
                {"id": "2"}, {"created_at": row["created_at"]}, {"version": 2}, {"question": "token: private"},
                {"source_snapshot": {"key": "private"}}, {"source_revision": False},
                {"analysis": {"engine_version": "unknown"}}, {"title": " "},
            )),
        ):
            with self.assertRaises(ValueError) as failure:
                source6.case_item(row | bad, scope="North", ordinal=1)
            self.assertNotIn("private", str(failure.exception))

    def test_projection_byte_limit(self):
        row = source6.synthetic_case_row(2)
        size = source6.MAX_EXPORT_BYTES - len(row["payload"].encode())
        for extra in (-1, 0, 1):
            data = row | {"payload": row["payload"] + " " * (size + extra)}
            if extra > 0:
                with self.assertRaises(ValueError):
                    source6.validate_case_data(data)
            else:
                source6.validate_case_data(data)


class FileTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.spec = dict(kind="original", bytes=3, sha256=sha256(b"abc").hexdigest())
        (self.root / "a").write_bytes(b"abc")

    def test_complete_hashes_and_exclusions(self):
        (self.root / "b").write_bytes(b"abc")
        (self.root / "config").write_bytes(b"synthetic")
        inventory = files.file_inventory(self.root, dict(
            a=self.spec, b=self.spec, config=dict(kind="config_reference", bytes=None, sha256=None)))
        self.assertEqual(inventory["duplicate_origins"], 1)
        self.assertEqual(inventory["bytes"], 6)
        self.assertNotIn(str(self.root), json.dumps(inventory))

    def test_sidecars_and_unknowns(self):
        for name in ("index.sqlite-wal", "index.sqlite-shm", "index.sqlite-journal", "extra"):
            path = self.root / name
            path.write_bytes(b"")
            with self.assertRaises(ValueError):
                files.file_inventory(self.root, {"a": self.spec})
            path.unlink()
        for manifest in ({"../a": self.spec}, {"a": self.spec | {"sha256": "0" * 64}},
                         {"a": self.spec | {"kind": "config_reference"}}):
            with self.assertRaises(ValueError):
                files.file_inventory(self.root, manifest)

    def test_link_metadata(self):
        mode = (self.root / "a").stat().st_mode
        for nlink, flags in ((2, 0), (1, files.stat.FILE_ATTRIBUTE_REPARSE_POINT)):
            info = SimpleNamespace(st_mode=mode, st_nlink=nlink, st_file_attributes=flags)
            with self.assertRaises(ValueError):
                files._ordinary(info)

    @unittest.skipUnless(files.os.name == "nt", "Windows drive API")
    def test_mapped_drive(self):
        with patch.object(files.ctypes.windll.kernel32, "GetDriveTypeW", return_value=4):
            with self.assertRaisesRegex(ValueError, "unsafe_root"):
                files.file_inventory(self.root, {"a": self.spec})

    def test_seal_requires_bound_verified_traffic(self):
        path = self.root / "_index" / "index.sqlite"
        path.parent.mkdir()
        source = schema._read("traffic/traffic.go", schema._TRAFFIC)
        db = sqlite3.connect(path)
        try:
            db.executescript(source.split("const indexSchema = ", 1)[1].split(chr(96))[1])
            db.execute("INSERT INTO exchanges(id,req_len,resp_len) VALUES ('A',1,0)")
            db.execute("INSERT INTO exchange_bodies(id,req_body) VALUES ('A',X'01')")
            db.commit()
            db.execute("PRAGMA query_only=ON")
            db.execute("BEGIN")
            traffic = schema.sqlite_snapshot(db)
        finally:
            db.close()
        base = SchemaTests.history()
        observed = {"history": ("one", "freeze", base), "traffic": ("one", "freeze", traffic)}
        args = dict(source_id="one", freeze_id="freeze", expected={"history": base, "traffic": traffic},
                    observed=observed, pending_writes=0)
        def capture():
            raw = path.read_bytes()
            declared = {"a": self.spec, "_index/index.sqlite": dict(
                kind="sqlite", bytes=len(raw), sha256=sha256(raw).hexdigest())}
            args["files"] = ("one", "freeze", files.file_inventory(self.root, declared))
            return self.root, declared
        inputs = capture()
        with self.assertRaisesRegex(ValueError, "traffic_files_required"):
            files.seal_inventory(**args)
        valid = files.seal_inventory(**args, traffic_files=inputs)
        self.assertEqual(len(valid), 64)
        for field in ("req_body", "resp_body"):
            db = sqlite3.connect(path)
            try:
                db.execute("UPDATE exchange_bodies SET req_body=X'01',resp_body=NULL")
                db.execute(f"UPDATE exchange_bodies SET {field}='é'")
                db.commit()
            finally:
                db.close()
            with self.assertRaisesRegex(ValueError, "file_"):
                files.seal_inventory(**args, traffic_files=inputs)
            inputs = capture()
            with self.assertRaisesRegex(ValueError, "body_storage_class"):
                files.seal_inventory(**args, traffic_files=inputs)

    def test_installation_and_freeze_are_bound(self):
        base = SchemaTests.history()
        inv = files.file_inventory(self.root, {"a": self.spec})
        kwargs = dict(source_id="one", freeze_id="stop", expected={"history": base},
                      observed={"history": ("one", "stop", base)},
                      files=("one", "stop", inv), pending_writes=0)
        original = files.seal_inventory(**kwargs)
        for changes in ({"source_id": "two"}, {"pending_writes": True}, {"pending_writes": 1},
                        {"files": ("one", "stale", inv)}, {"observed": {}}):
            with self.assertRaises(ValueError):
                files.seal_inventory(**(kwargs | changes))
        other = kwargs | dict(source_id="two", observed={"history": ("two", "stop", base)},
                              files=("two", "stop", inv))
        self.assertNotEqual(original, files.seal_inventory(**other))
