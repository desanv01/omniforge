"""Only synthetic, in-memory evidence. Nothing is rendered or requested."""
from copy import deepcopy
from hashlib import sha256
import json
from unittest import TestCase

from packages.contracts.review import browser as wire
from services.api.errors import Problem
from services.api.review.browser_import import parse_submission, redacted_har, validate_session

SITE = "https://training.invalid"
PHRASE = "Café · Review ready"


def page(content, kind="html"):
    return {"kind": kind, "name": "sample.html" if kind == "html" else "sample.txt",
            "content": content, "retain_bodies": False}


def exchange(path="/handbook", status=200, target="", body=None):
    content = {"mimeType": "text/plain; charset=UTF-8"}
    if body is not None:
        content["text"] = body
    return {"startedDateTime": "2026-12-26T10:00:00.001Z", "time": 2.5,
            "request": {"method": "GET", "url": SITE + path},
            "response": {"status": status, "redirectURL": target, "content": content}}


def har(*entries, retain=False):
    content = json.dumps({"log": {"version": "1.2", "entries": entries}}, ensure_ascii=False)
    return {"kind": "har", "name": "synthetic.har", "content": content, "retain_bodies": retain}


class BrowserImportTests(TestCase):
    def refused(self, value, status=422):
        with self.assertRaises(Problem) as caught:
            parse_submission(value)
        self.assertEqual(caught.exception.status, status)
        self.assertNotIn("MUST_NOT_APPEAR", caught.exception.message)

    def test_inert_exact_page_preserves_bom_crlf_unicode_and_repetition(self):
        source = f"\ufeff<p>{PHRASE}</p>\r\n<script>throw 1</script>\r\n<p>{PHRASE}</p>"
        raw = source.encode()
        parsed = parse_submission(page(source))
        self.assertEqual(parsed["text"].encode(), raw)
        self.assertEqual((parsed["start_byte"], parsed["end_byte"]), (0, len(raw)))
        self.assertEqual(parsed["sha256"], sha256(raw).hexdigest())
        self.assertEqual(parsed["input_sha256"], parsed["sha256"])
        self.assertEqual(parsed["original"], "exact")
        self.assertEqual(parsed["exchanges"], [])
        self.assertEqual(validate_session(parsed), parsed)
        with self.assertRaises(Problem):
            redacted_har(parsed)

    def test_private_fields_omitted_before_preview_and_redacted_round_trip(self):
        first = exchange("/start", 302, "/handbook")
        first["request"]["headers"] = [{"name": "Authorization", "value": "Bearer MUST_NOT_APPEAR"}]
        last = exchange("/handbook?key=MUST_NOT_APPEAR#MUST_NOT_APPEAR", body=PHRASE)
        last["request"].update(cookies=[{"name": "test", "value": "MUST_NOT_APPEAR"}],
                               postData={"text": "MUST_NOT_APPEAR"})
        data = har(first, last, exchange(body=PHRASE), retain=True)
        saved = parse_submission(data)
        self.assertNotIn("MUST_NOT_APPEAR", json.dumps(saved))
        self.assertTrue({"query", "cookies", "form", "headers", "fragment"}.issubset(saved["omissions"]))
        self.assertEqual(saved["original"], "sanitized")
        self.assertEqual(saved["input_sha256"], sha256(data["content"].encode()).hexdigest())
        self.assertNotEqual(saved["sha256"], saved["input_sha256"])
        self.assertEqual(saved["time_basis"], "supplied")
        self.assertEqual(validate_session(saved), saved)
        start, target, again = saved["exchanges"]
        self.assertIsNone(start["redirect_sequence"])
        self.assertIn("redirect_incomplete", start["omissions"])
        self.assertEqual(target["resource"], SITE + "/handbook")
        self.assertEqual(again["occurrence"], 2)
        self.assertEqual(again["path"], "/log/entries/2")
        self.assertEqual(again["body_bytes"], len(PHRASE.encode()))
        self.assertEqual(again["body_sha256"], sha256(PHRASE.encode()).hexdigest())
        output = json.dumps(redacted_har(saved))
        self.assertNotIn("MUST_NOT_APPEAR", output)
        self.assertNotIn("Review ready", output)
        imported = parse_submission({**data, "content": output})
        self.assertEqual(validate_session(imported), imported)
        for before, after in zip(saved["exchanges"], imported["exchanges"], strict=True):
            for key in ("sequence", "occurrence", "method", "resource", "status", "redirect_sequence"):
                self.assertEqual(before[key], after[key])
            self.assertIsNone(after["body"])
            self.assertIsNone(after["body_bytes"])

    def test_default_omissions_and_explicit_retention(self):
        row = exchange(body="MUST_NOT_APPEAR")
        saved = parse_submission(har(row))
        self.assertNotIn("MUST_NOT_APPEAR", str(saved))
        self.assertIn("body_not_retained", saved["omissions"])
        self.assertEqual(validate_session(saved), saved)
        for reason, change in (("encoded_body", {"encoding": "base64"}),
                               ("unsupported_mime", {"mimeType": "image/png"}),
                               ("unsupported_charset", {"mimeType": "text/html; charset=latin1"})):
            current = deepcopy(row)
            current["response"]["content"].update(change)
            result = parse_submission(har(current, retain=True))
            self.assertIn(reason, result["omissions"])
            self.assertNotIn("MUST_NOT_APPEAR", str(result))
            self.assertEqual(validate_session(result), result)
        self.refused(har(exchange(body="token=MUST_NOT_APPEAR"), retain=True))
        self.refused(har(exchange(body="password=MUST_NOT_APPEAR"), retain=True))
        self.refused(har(exchange(body="Bearer MUST_NOT_APPEAR"), retain=True))

    def test_limits_cover_actual_utf8_bytes_and_total_retained(self):
        raw = "é" * (wire.PAGE_BYTES // 2)
        self.assertEqual(parse_submission(page(raw, "text"))["bytes"], wire.PAGE_BYTES)
        self.refused(page(raw + "!"), 413)
        sample = har()
        sample["content"] = sample["content"].ljust(wire.HAR_BYTES)
        self.assertEqual(parse_submission(sample)["input_bytes"], wire.HAR_BYTES)
        self.refused({**sample, "content": sample["content"] + " "}, 413)
        text = "é" * (wire.BODY_BYTES // 2)
        row = exchange(body=text)
        full = [row] * (wire.TOTAL_BODIES // wire.BODY_BYTES)
        self.assertEqual(parse_submission(har(*full, retain=True))["exchanges"][0]["body_bytes"],
                         wire.BODY_BYTES)
        self.refused(har(*full, exchange(body="x"), retain=True), 413)
        self.refused(har(exchange(body=text + "!"), retain=True), 413)
        self.assertEqual(len(parse_submission(har(*[exchange()] * 100))["exchanges"]), 100)
        self.refused(har(*[exchange()] * 101), 413)

    def test_redirect_only_links_adjacent_matching_observations(self):
        rows = [exchange(f"/{i}", 302, f"/{i+1}") for i in range(11)]
        saved = parse_submission(har(*rows[:10], exchange("/10")))
        self.assertEqual(validate_session(saved), saved)
        self.assertEqual([row["redirect_sequence"] for row in saved["exchanges"]], [*range(2, 12), None])
        self.refused(har(*rows), 413)
        incomplete = parse_submission(har(rows[0], exchange("/other"), exchange("/1")))
        self.assertIn("redirect_incomplete", incomplete["omissions"])
        self.assertIsNone(incomplete["exchanges"][0]["redirect_sequence"])
        blocked = parse_submission(har(exchange(status=0)))
        self.assertIn("response_unavailable", blocked["omissions"])
        self.assertEqual(parse_submission(har())["exchanges"], [])

    def test_reject_malformed_tail_duplicates_unsafe_labels_and_private_text(self):
        for invalid in ("", "password=MUST_NOT_APPEAR", "prefix\x00tail", "sample@example.invalid",
                        '<input type="password">', "C:\\private\\test.txt", "\ud800"):
            self.refused(page(invalid))
        for fields in ({"name": "../x.html"}, {"retain_bodies": 1}, {"mode": "online"}):
            self.refused({**page("x"), **fields})
        for bad in ("https://user:MUST_NOT_APPEAR@training.invalid/a", "file:///test", "data:text/plain,a",
                    SITE + "/../passage", SITE + "/path;token=secret", "https://127.0.0.1/test"):
            row = exchange()
            row["request"]["url"] = bad
            self.refused(har(row))
        for invalid in (exchange(status=True), exchange(status=999), {"request": {}},
                        {**exchange(), "time": -1}, {**exchange(), "startedDateTime": "yesterday"}):
            self.refused(har(exchange(), invalid))
        valid = har(exchange())
        for raw in (valid["content"] + "trailing", '{"log":{"version":"1.2","entries":[],"entries":[]}}',
                    '{"log":{"version":"1.2","entries":[]},"extra":1e999}',
                    '{"log":{"version":"1.2","entries":[]},"extra":NaN}'):
            self.refused({**valid, "content": raw})

    def test_restore_rebuilds_projection_and_ignores_no_extra_fields(self):
        page_session = parse_submission(page(PHRASE))
        for patch in ({"bytes": 1}, {"start_byte": False}, {"original": "sanitized"}, {"text": "different"}):
            with self.assertRaises(Problem):
                validate_session({**page_session, **patch})
        saved = parse_submission(har(exchange(body=PHRASE), retain=True))
        for patch in ({"body": "changed"}, {"body_sha256": "a" * 64}, {"body_bytes": True},
                      {"sequence": 2}, {"occurrence": 2}, {"path": "other"}, {"status": 204},
                      {"headers": []}, {"redirect_sequence": 1}, {"resource": SITE + "/x?bad=1"}):
            corrupt = deepcopy(saved)
            corrupt["exchanges"][0].update(patch)
            with self.subTest(delta=patch), self.assertRaises(Problem) as caught:
                validate_session(corrupt)
            self.assertEqual(caught.exception.code, "browser_integrity")
