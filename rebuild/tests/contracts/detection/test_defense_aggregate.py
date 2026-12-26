"""Synthetic projection checks and a scripted database API. Never opens DuckDB."""
from collections import Counter
from copy import deepcopy
from io import BytesIO
import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from services.api.defense import aggregate as api, analysis
from services.api.defense.engine_inputs import digest, encoded


def reference(*, grouped=True):
    query = {"filters": [{"field": "action", "op": "equals", "value": "open", "case_sensitive": True}]}
    if grouped:
        query["group_by"] = "team"
    items = [{"team": "North", "action": "open"}, {"team": "South", "action": "open"},
             {"team": "North", "action": "open"}, {"action": "open"},
             {"team": "West", "action": "close"}, {"team": "West"}]
    raw = b"\n".join(encoded({"event_id": str(i), "fields": fields}) for i, fields in enumerate(items))
    result = analysis.preview(raw, query=query)
    data = analysis.reference_projection(raw, options=None, query=query, expected_receipt=result["receipt"])
    assert result["reference_sha256"] == digest(data)
    return data


def request(data):
    return api.request_bytes(data, reference_sha256=digest(data))


class Script:
    """Only an exact, closed SQL verb set, with independently recomputed rows."""
    __version__ = "2.0.1"

    def __init__(self, fault=None):
        self.fault = fault
        self.opened, self.closed = 0, 0
        self.input, self.calls = [], []
        self.opts = None

    def connect(self, *, database, config):
        assert database == ":memory:"
        self.opts = config
        if self.fault == "connect":
            raise RuntimeError("private")
        self.opened += 1
        return self

    def executemany(self, sql, rows):
        assert sql == "INSERT INTO admitted VALUES (?, ?, ?)"
        assert not self.input and 1 <= len(rows) <= api.MAX_ROWS
        self.calls.append(sql)
        self.input = rows.copy()
        if self.fault == "insert":
            raise RuntimeError("private")

    def execute(self, sql):
        self.calls.append(sql)
        if sql in (api._DISABLE_ACCESS, api._DISABLE_PROGRESS, api._LOCK, api._CREATE):
            return self
        if sql == api._SETTINGS:
            settings = ["v2.0.1", 1, "64.0 MiB", "", "0 bytes", *([False] * 7), True]
            if type(self.fault) is int:
                bad = ["v2.0.0", True, "128.0 MiB", "somewhere", "1 B", *([True] * 7), False]
                settings[self.fault] = bad[self.fault]
            if self.fault == "late" and self.calls.count(sql) == 2:
                settings[5] = True
            result = [tuple(settings)]
        elif sql == api._READBACK:
            result = self.input.copy()
            if self.fault == "row":
                result.reverse()
        elif sql == api._TOTALS:
            states = [state for _, state, _ in self.input]
            counts = [len(states), states.count("matched"), states.count("unknown"), states.count("no_match")]
            if self.fault == "count":
                counts[1] += 1
            if self.fault == "boolean":
                counts[2] = True
            result = [tuple(counts)]
        elif sql == api._GROUPS:
            counts = Counter(g for _, state, g in self.input if state == "matched")
            result = sorted(counts.items(), key=lambda pair: (-pair[1], pair[0] is None, pair[0]))
            if self.fault == "group":
                result.pop()
        else:
            raise AssertionError("outside fixed SQL profile")
        return SimpleNamespace(fetchall=lambda: result)

    def close(self):
        self.closed += 1
        if self.fault == "close":
            raise RuntimeError("private")
        if self.fault == "uncertain":
            return False


def run(raw, engine, destination=None):
    out = BytesIO() if destination is None else destination
    with patch.object(api, "_native", return_value=engine):
        code = api._run(BytesIO(raw), out)
    return code, out.getvalue()


class AggregateTests(unittest.TestCase):
    def test_exact_reference_and_receipt_after_close(self):
        for grouped in (True, False):
            data = reference(grouped=grouped)
            raw = request(data)
            self.assertEqual(raw, encoded(data) + b"\n")
            for forbidden in (b"North", b"event_id", b"action", b"open", b"team"):
                self.assertNotIn(forbidden, raw)
            engine = Script()
            class AfterClose(BytesIO):
                def write(self, value):
                    assert engine.closed == 1
                    return super().write(value)
            code, response = run(raw, engine, AfterClose())
            self.assertEqual((code, engine.opened, engine.closed), (0, 1, 1))
            receipt = api.verify_output(raw, response)
            self.assertEqual(receipt["reference_sha256"], digest(data))
            self.assertEqual(receipt["version"], "2.0.1")
            self.assertEqual(receipt["groups_sha256"], digest(data["expected"]["groups"]))
            self.assertEqual(receipt["group_count"], 3 if grouped else 0)
            self.assertEqual(tuple(receipt[k] for k in ("accepted", "filtered", "unknown", "no_match")),
                             (6, 4, 1, 1))
            self.assertEqual(receipt["grouped"], grouped)
            self.assertTrue(receipt["matched"] and receipt["closed"])
            self.assertEqual(api._GROUPS in engine.calls, grouped)
            self.assertEqual(engine.calls.count(api._SETTINGS), 2)
            self.assertLessEqual(len(response), api.MAX_OUTPUT)
            self.assertEqual(engine.opts["memory_limit"], "64MiB")
            self.assertEqual(engine.opts["temp_directory"], "")
            self.assertEqual(engine.opts["max_temp_directory_size"], "0B")
            self.assertEqual(engine.calls[:4], ["SET enable_external_access = false",
                             "SET enable_progress_bar = false", api._LOCK, api._SETTINGS])
            for name in ("allow_community_extensions", "allow_unsigned_extensions",
                         "autoinstall_known_extensions", "autoload_known_extensions", "allow_persistent_secrets"):
                self.assertEqual(engine.opts[name], "false")

    def test_all_groups_past_page_cap_and_empty_projection(self):
        for size in (0, 1000):
            keys = [digest(i) for i in range(size)]
            data = {"schema": "omniforge.local-aggregate-reference.v1", "grouped": True,
                    "rows": [{"ordinal": i, "disposition": "matched", "group_sha256": key}
                             for i, key in enumerate(keys)],
                    "expected": {"accepted": size, "filtered": size, "unknown": 0, "no_match": 0,
                                 "groups": [{"group_sha256": key, "count": 1} for key in sorted(keys)]}}
            raw = request(data)
            self.assertLessEqual(len(raw), api.MAX_INPUT)
            code, out = run(raw, Script())
            self.assertEqual(code, 0)
            self.assertEqual(api.verify_output(raw, out)["group_count"], size)
            if size:
                self.assertEqual(run(raw, Script("group")), (5, b""))

    def test_input_bytes_shape_and_reference_pin_rejected_before_engine(self):
        data = reference()
        raw = request(data)
        with self.assertRaises(api.AggregateError):
            api.request_bytes(data, reference_sha256="0" * 64)
        failures = [raw[:-1], raw + b"\n", raw + b"{}", b"\xff", b"x" * (api.MAX_INPUT + 1),
                    b"[" * 1500, b'{"schema":"x",' + raw[1:], json.dumps(data).encode() + b"\n"]
        for mutation in (lambda d: d.update(sql="select"),
                         lambda d: d.update(grouped=1),
                         lambda d: d.update(grouped=False),
                         lambda d: d["rows"].extend([d["rows"][0]] * 1001),
                         lambda d: d["rows"][0].update(ordinal=False),
                         lambda d: d["rows"][1].update(ordinal=0),
                         lambda d: d["rows"][1].update(disposition="DROP"),
                         lambda d: d["rows"][1].update(group_sha256="F" * 64),
                         lambda d: d["rows"][1].update(raw="not permitted"),
                         lambda d: d["expected"].update(filtered=5),
                         lambda d: d["expected"].update(unknown=True),
                         lambda d: d["expected"]["groups"].reverse(),
                         lambda d: d["expected"]["groups"][-1].update(count=True)):
            bad = deepcopy(data)
            mutation(bad)
            with self.assertRaises(api.AggregateError):
                request(bad)
            failures.append(encoded(bad) + b"\n")
        with patch.object(api, "_native") as load:
            for bad in failures:
                out = BytesIO()
                self.assertEqual(api._run(BytesIO(bad), out), 2)
                self.assertEqual(out.getvalue(), b"")
            load.assert_not_called()

    def test_version_settings_and_sql_failures(self):
        raw = request(reference())
        wrong = Script()
        wrong.__version__ = "2.0.0"
        self.assertEqual(run(raw, wrong), (3, b""))
        self.assertEqual(wrong.opened, 0)
        self.assertEqual(run(raw, Script("connect")), (3, b""))
        for fault in (*range(13), "late", "insert", "row", "count", "boolean", "group", "close", "uncertain"):
            engine = Script(fault)
            expected = (5 if fault in ("row", "group", "count", "boolean") else
                        6 if fault in ("close", "uncertain") else 4)
            self.assertEqual(run(raw, engine), (expected, b""), fault)
            self.assertEqual(engine.closed, 1)

    def test_receipt_is_exact_and_bound_to_original_request(self):
        raw = request(reference())
        code, response = run(raw, Script())
        self.assertEqual(code, 0)
        with self.assertRaises(api.AggregateError):
            api.verify_output(request(reference(grouped=False)), response)
        for candidate in (response + b" ", response[:-1], response.replace(b"2.0.1", b"2.0.0"),
                          response.replace(b"true", b"false"), b"x" * (api.MAX_OUTPUT + 1)):
            with self.assertRaises(api.AggregateError):
                api.verify_output(raw, candidate)

    def test_closed_entry_and_failed_io(self):
        with patch.object(api, "_native") as load:
            for argv in (["entry"], ["entry", "custom"], ["entry", api.ARGUMENT, "more"]):
                with patch.object(api.sys, "argv", argv):
                    self.assertEqual(api.main(), 2)
            load.assert_not_called()
        class Short(BytesIO):
            def write(self, value):
                return 0
        class FlushFailure(BytesIO):
            def flush(self):
                raise OSError
        for out in (Short(), FlushFailure()):
            engine = Script()
            self.assertEqual(run(request(reference()), engine, out)[0], 7)
            self.assertEqual(engine.closed, 1)
