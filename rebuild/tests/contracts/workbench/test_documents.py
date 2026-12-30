"""Synthetic document inputs, real bounded PDF reader when installed and an in-memory SQL port."""
from contextlib import contextmanager
from copy import deepcopy
from datetime import datetime, timezone
from hashlib import sha256
from importlib.util import find_spec
from io import BufferedReader, BytesIO
import json
from types import SimpleNamespace
from unittest import TestCase, skipUnless
from unittest.mock import Mock, patch
from uuid import UUID, uuid4

from services.api.contracts import ArtifactAssociation
from services.api.workbench import documents as search, documents_extract as extract, documents_pdf as pdf

WORKSPACE, CASE, OWNER, EPOCH = (UUID(int=n) for n in range(1, 5))


def source(raw, name="training.txt", index=10):
    origin = ArtifactAssociation(id=UUID(int=index), case_id=CASE, artifact_id=UUID(int=7),
        source_id=UUID(int=index + 100), sha256=sha256(raw).hexdigest(), bytes=len(raw),
        original_name=name, media_type="application/octet-stream", imported_at=datetime.now(timezone.utc),
        publication_status="committed", revision=1)
    return origin, raw


def training_pdf(pages=1):
    """Tiny text-bearing or blank pages, no outside resources."""
    ids = [f"{5 + n} 0 R" for n in range(pages)]
    content = b"BT /F1 12 Tf 20 20 Td (Training excerpt) Tj ET"
    objects = [b"<< /Type /Catalog /Pages 2 0 R >>",
               f"<< /Type /Pages /Kids [{' '.join(ids)}] /Count {pages} >>".encode(),
               b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
               b"<< /Length %d >>\nstream\n" % len(content) + content + b"\nendstream"]
    for i in range(pages):
        text = b"/Contents 4 0 R" if not i else b""
        objects.append(b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] "
                       b"/Resources << /Font << /F1 3 0 R >> >> " + text + b" >>")
    result = b"%PDF-1.4\n"
    offsets = []
    for index, obj in enumerate(objects, 1):
        offsets.append(len(result))
        result += f"{index} 0 obj\n".encode() + obj + b"\nendobj\n"
    start = len(result)
    result += f"xref\n0 {len(objects)+1}\n0000000000 65535 f \n".encode()
    result += b"".join(f"{pos:010d} 00000 n \n".encode() for pos in offsets)
    return result + f"trailer\n<< /Root 1 0 R /Size {len(objects)+1} >>\nstartxref\n{start}\n%%EOF\n".encode()


class Port:
    """Observe savepoint boundaries, authorization pins and exact persisted rows."""
    def __init__(self, selected):
        self.docs = [d for d, _ in extract.selection(CASE, selected)]
        self.head = None
        self.rows = {}
        self.grant = uuid4()
        self.authorized = self.write = True
        self.ranked = False

    @contextmanager
    def begin_nested(self):
        previous = deepcopy((self.head, self.rows))
        try:
            yield
        except Exception:
            self.head, self.rows = previous
            raise

    def execute(self, statement, params):
        sql = str(statement)
        result = Mock()
        if sql.startswith(search._SCOPE):
            row = SimpleNamespace(review_epoch=self.grant, can_write=self.write, revision=3)
            result.one_or_none.return_value = row if self.authorized and params["epoch"] == EPOCH else None
        elif sql == search._ORIGINS:
            result.mappings.return_value.all.return_value = [d for d in self.docs if
                UUID(d["association_id"]) in params["selected"]]
        elif sql.startswith("SELECT pg_advisory_xact_lock"):
            pass
        elif sql.startswith("INSERT INTO workbench_document_generations"):
            self.pending = SimpleNamespace(generation=params["generation"], coverage=json.loads(params["coverage"]),
                                           checksum=params["checksum"], grant_epoch=params["grant_epoch"])
            self.rows[params["generation"]] = []
        elif sql == search._INSERT:
            for item in params:
                self.rows[item["generation"]].append({k: v for k, v in item.items() if k != "generation"})
        elif sql == search._ROWS:
            result.mappings.return_value = self.rows[params["generation"]]
        elif sql.startswith("DELETE FROM workbench_document_generations"):
            if self.head:
                del self.rows[self.head.generation]
            self.head = None
        elif sql.startswith("UPDATE workbench_document_generations"):
            self.head = self.pending
        elif sql.startswith(search._HEAD):
            result.one.return_value = self.head
            result.one_or_none.return_value = self.head if self.head and self.head.grant_epoch == self.grant else None
        elif sql == search._RANK:
            self.ranked = True
            assert params["generation"] == self.head.generation and params["grant_epoch"] == self.grant
            result.all.return_value = [SimpleNamespace(ordinal=0, score=600, total=1)]
        else:
            raise AssertionError(sql)
        return result


class DocumentTests(TestCase):
    def setUp(self):
        raw = "Zoë → Review ready · Review ready".encode()
        self.items = [source(raw, "second.md", 11), source(raw)]
        self.port = Port(self.items)
        self.scope = self.port, WORKSPACE, CASE, OWNER, EPOCH

    def build(self, check=lambda: True):
        return search.build(*self.scope, self.items, check)

    def lookup(self, query, mode="exact", **kwargs):
        return search.search(*self.scope, query, mode=mode, check=lambda: True, **kwargs)

    def project(self, raw, name):
        return extract.extract(extract.selection(CASE, [source(raw, name)]), lambda: True)

    def test_duplicate_bytes_exact_occurrences_and_origin_id(self):
        stats = self.build()
        self.assertEqual((stats["documents"], stats["passages"]), (2, 2))
        first = self.lookup("Review ready", limit=1)
        self.assertEqual((first["total"], first["next_offset"]), (4, 1))
        page = self.lookup("Review ready", limit=3, offset=1, generation=first["generation"])
        self.assertEqual(page["generation"], stats["generation"])
        hit, other = page["hits"][:2]
        self.assertNotEqual(hit["source_id"], other["source_id"])
        self.assertEqual(hit["sha256"], other["sha256"])
        self.assertTrue(hit["citable"])
        raw = self.items[0][1]
        self.assertEqual(hit["start_byte"], raw.rindex(b"Review ready"))
        self.assertEqual(hit["start_text"], raw.decode().rindex("Review ready"))
        self.assertEqual(hit["passage_sha256"], sha256(raw[hit["start_byte"]:hit["end_byte"]]).hexdigest())
        self.assertEqual(self.lookup(other["source_id"], "id")["hits"][0]["association_id"],
                         other["association_id"])
        self.assertFalse(self.lookup(hit["association_id"], "id")["hits"][0]["citable"])

    def test_multiline_csv_raw_offsets_utf8_boundary_and_overlap(self):
        raw = '\ufeff"line\none",part\r\n"résumé",ready\r\n'.encode()
        coverage, rows = self.project(raw, "sheet.CSV")
        self.assertEqual(coverage[0]["status"], "ready")
        self.assertEqual([r["row_number"] for r in rows], [1, 2])
        self.assertEqual(raw[rows[1]["start_byte"]:], rows[1]["body"].encode())
        raw = b"z" * (extract.PASSAGE_BYTES - 1) + "港aaaa".encode()
        coverage, rows = self.project(raw, "split.txt")
        docs = {d["association_id"]: d for d in coverage}
        total, hits = search._literal(docs, rows, "z港", 0, 50, lambda: True)
        self.assertEqual((total, hits[0]["start_byte"]), (1, extract.PASSAGE_BYTES - 2))
        self.assertEqual(search._literal(docs, rows, "aa", 0, 50, lambda: True)[0], 3)

    def test_unsupported_and_malformed_documents_have_no_searchable_prefix(self):
        for data, name, expected in ((b"x\x00", "no.txt", "unsupported_encoding"),
                (b"\xff", "bytes.md", "unsupported_encoding"), (b"ok\n\"open", "bad.csv", "invalid_csv"),
                (b" \n", "blank.txt", "no_text"), (b"text", "app.bin", "unsupported_format")):
            coverage, rows = self.project(data, name)
            self.assertEqual((coverage[0]["status"], rows), (expected, []))
        with patch.object(extract, "MAX_PASSAGES", 1):
            coverage, rows = self.project(b"first\nsecond\n", "sheet.csv")
            self.assertEqual((coverage[0]["status"], rows), ("passage_limit", []))

    def test_selection_authority_integrity_and_query_limits(self):
        first = self.items[0]
        for invalid in ([], [first] * 2, [(first[0], b"wrong")],
                        [(first[0].model_copy(update={"case_id": uuid4()}), first[1])]):
            with self.assertRaises(search.DocumentError):
                extract.selection(CASE, invalid)
        for count in (31, 32, 33):
            items = [source(b"x", index=200 + i) for i in range(count)]
            if count > 32:
                with self.assertRaises(search.DocumentError):
                    extract.selection(CASE, items)
            else:
                self.assertEqual(len(extract.selection(CASE, items)), count)
        for delta in (-1, 0, 1):
            item = source(b"x" * (extract.MAX_BYTES + delta))
            if delta == 1:
                with self.assertRaises(search.DocumentError):
                    extract.selection(CASE, [item])
            else:
                self.assertEqual(len(extract.selection(CASE, [item])), 1)
        self.build()
        for query, limit in ((" ", 1), ("y", 51), ("y", True), ("é" * 129, 1), ("\x00", 1)):
            with self.assertRaises(search.DocumentError):
                self.lookup(query, limit=limit)
        for limit in (49, 50):
            self.assertEqual(self.lookup("é" * 128, limit=limit)["total"], 0)

    def test_generation_switch_cancellation_and_stale_results(self):
        previous = self.build()
        key = previous["generation"]

        def cancel_after_switch():
            return not self.port.head or str(self.port.head.generation) == key

        with self.assertRaises(search.DocumentError):
            self.build(cancel_after_switch)
        self.assertEqual(self.lookup("ready")["generation"], key)
        self.assertNotEqual(self.build()["generation"], key)
        with self.assertRaises(search.DocumentError):
            self.lookup("ready", generation=key, offset=1)
        self.port.rows[self.port.head.generation][0]["body"] = "Changed"
        with self.assertRaises(search.DocumentError):
            self.lookup("Changed", "full_text")
        self.assertFalse(self.port.ranked)

    def test_full_text_authority_before_ranking_and_stale_exact_fallback(self):
        self.build()
        result = self.lookup("Ready", "full_text")
        self.assertEqual((result["hits"][0]["score"], result["fallback"]), (600, False))
        self.port.ranked = False
        self.port.grant = uuid4()
        with self.assertRaises(search.DocumentError):
            self.lookup("ready", "full_text")
        result = self.lookup("ready", "full_text", selected=[self.items[0]])
        self.assertEqual((result["mode"], result["total"], result["fallback"]), ("exact", 2, True))
        self.port.authorized = False
        with self.assertRaises(search.DocumentError):
            self.lookup("ready", "full_text", selected=self.items)
        self.assertFalse(self.port.ranked)

    def test_cancellation_on_final_permission_check_denies_release(self):
        self.build()
        self.port.write = False
        with self.assertRaises(search.DocumentError):
            self.build()
        with self.assertRaises(search.DocumentError):
            search.search(*self.scope, "ready", mode="full_text", check=lambda: not self.port.ranked)
        self.assertTrue(self.port.ranked)

    def test_pdf_refuses_unsupported_limits_before_input(self):
        fake = Mock()
        with patch.object(pdf, "_bounded", return_value=False), patch.object(pdf.sys, "stdin", fake):
            self.assertEqual(pdf._parse(), ("extractor_unavailable", []))
            fake.buffer.read.assert_not_called()

    def test_pdf_missing_startxref_is_rejected_before_import(self):
        for raw in (b"%PDF-1.4\ntruncated", training_pdf().split(b"startxref")[0] + b"%%EOF"):
            with patch.object(pdf, "_bounded", return_value=True), \
                    patch.object(pdf.sys, "stdin", SimpleNamespace(buffer=BytesIO(raw))), \
                    patch.dict(pdf.sys.modules, {"pypdf": None}):
                self.assertEqual(pdf._parse(), ("unreadable", []))

    def test_pdf_missing_or_wrong_reader_never_claims_corruption(self):
        for reader in (None, Mock(__version__="unknown")):
            with patch.object(pdf, "_bounded", return_value=True), \
                    patch.object(pdf.sys, "stdin", SimpleNamespace(buffer=BytesIO(training_pdf()))), \
                    patch.dict(pdf.sys.modules, {"pypdf": reader}):
                self.assertEqual(pdf._parse(), ("extractor_unavailable", []))

    def test_pdf_buffered_input_waits_for_all_fragments(self):
        class Fragmented(BytesIO):
            def readinto(self, buffer):
                return super().readinto(memoryview(buffer)[:7])

        raw = training_pdf(2)
        parser = Mock(__version__=pdf.VERSION)
        parser.PdfReader.return_value.is_encrypted = True
        with BufferedReader(Fragmented(raw)) as stream, patch.object(pdf, "_bounded", return_value=True), \
                patch.object(pdf.sys, "stdin", SimpleNamespace(buffer=stream)), \
                patch.dict(pdf.sys.modules, {"pypdf": parser}):
            self.assertEqual(pdf._parse(), ("encrypted", []))
            self.assertEqual(parser.PdfReader.call_args.args[0].getvalue(), raw)

    @skipUnless(find_spec("pypdf"), "requires locked pypdf")
    def test_resource_limited_pdf_page_text_and_no_original_offset(self):
        coverage, rows = self.project(training_pdf(2), "training.pdf")
        self.assertEqual(coverage[0]["status"], "partial")
        self.assertEqual(coverage[0]["no_text_pages"], [2])
        hit = search._hit(coverage[0], rows[0], value=rows[0]["body"])
        self.assertEqual((hit["page"], hit["start_text"], hit["start_byte"]), (1, 0, None))
        self.assertIn("Training excerpt", hit["text"])
        self.assertFalse(hit["citable"])
        for count in (99, 100, 101):
            status, pages = pdf.extract(training_pdf(count), 5)
            self.assertEqual((status, len(pages)), ("ready", count) if count <= 100 else ("page_limit", 0))

    def test_pdf_counts_survive_interruption_but_text_never_does(self):
        for count in (99, 100, 101):
            with self.subTest(count=count):
                raw = training_pdf(count)
                header = f"pages={count}\n".encode()
                # Even a complete payload is ineligible if the worker timed out.
                output = header + json.dumps(["ready", ["private excerpt"] * count]).encode()
                with patch.object(pdf, "_run", return_value=(output, "time_limit")), self.assertLogs(pdf.__name__) as log:
                    self.assertEqual(pdf.extract(raw, 0.01),
                                     ("page_limit" if count > 100 else "time_limit", []))
                self.assertIn(f"pages={count} budget_s=0.010", log.output[0])
                self.assertIn("termination=time_limit", log.output[0])
                self.assertNotIn("private excerpt", log.output[0])
                with patch.object(pdf, "_run", return_value=(header, "reader_interrupted")):
                    self.assertEqual(pdf.extract(raw, 5),
                                     ("page_limit" if count > 100 else "reader_interrupted", []))

    def test_pdf_incomplete_count_never_claims_a_page_cap(self):
        raw = training_pdf(101)
        for incomplete in (b"", b"pages=101", b"pages=101x\n", b'["page_limit", []]'):
            with patch.object(pdf, "_run", return_value=(incomplete, "time_limit")), self.assertLogs(pdf.__name__) as log:
                coverage, rows = self.project(raw, "training.pdf")
            self.assertEqual((coverage[0]["status"], coverage[0]["pages"], rows), ("time_limit", 0, []))
            self.assertIn("pages=None", log.output[0])
        with patch("subprocess.Popen") as run:
            self.assertEqual(pdf.extract(raw, 0), ("time_limit", []))
            self.assertEqual(pdf.extract(b"x" * (pdf.MAX_BYTES + 1), 10), ("input_limit", []))
            run.assert_not_called()

    def test_pdf_clean_exit_still_requires_a_matching_count(self):
        for header in (b"", b"pages=2\n"):
            with patch.object(pdf, "_run", return_value=(header + b'["ready", ["partial"]]', None)):
                self.assertEqual(pdf.extract(training_pdf(2), 5), ("extractor_unavailable", []))

    def test_pdf_output_and_utf8_limits_never_return_a_prefix(self):
        raw = training_pdf()
        with patch.object(pdf, "MAX_BYTES", len(raw)):
            for extra, status in (("", "ready"), ("é", "extractor_unavailable")):
                output = b"pages=2\n" + json.dumps(["ready", ["x" * len(raw), extra]]).encode() + b"\nexit=5"
                with patch.object(pdf, "_run", return_value=(output, None)):
                    self.assertEqual(pdf.extract(raw, 5), (status, ["x" * len(raw), ""] if not extra else []))
            oversized = b'pages=1\n["ready", ["prefix"]]' + b" " * (6 * len(raw) + 4096)
            with patch.object(pdf, "_run", return_value=(oversized, None)):
                self.assertEqual(pdf.extract(raw, 5), ("output_limit", []))

    def test_pdf_expired_import_or_count_never_starts_the_next_phase(self):
        for clock in ([1, 3], [1, 2, 3]):
            reader = Mock(__version__=pdf.VERSION)
            page = Mock()
            reader.PdfReader.return_value.is_encrypted = False
            reader.PdfReader.return_value.pages = [page]
            with patch.object(pdf, "_bounded", return_value=True), \
                    patch.object(pdf.sys, "stdin", SimpleNamespace(buffer=BytesIO(training_pdf()))), \
                    patch.object(pdf.sys, "stdout", SimpleNamespace(buffer=BytesIO())), \
                    patch.dict(pdf.sys.modules, {"pypdf": reader}), patch.object(pdf, "perf_counter_ns", side_effect=clock):
                self.assertEqual(pdf._parse(deadline=3), ("time_limit", []))
                self.assertEqual(reader.PdfReader.called, len(clock) == 3)
                page.extract_text.assert_not_called()

    def test_pdf_startup_uses_the_same_deadline_as_processing(self):
        for timeout, cap in ((0.01, 10_000_000), (15, 5 * pdf.NS)):
            with patch("subprocess.Popen") as spawn, patch.object(pdf, "perf_counter_ns",
                    side_effect=[0, cap, cap]), self.assertLogs(pdf.__name__) as log:
                worker = spawn.return_value.__enter__.return_value
                self.assertEqual(pdf.extract(b"%PDF-1.4\ntruncated", timeout), ("time_limit", []))
                self.assertEqual(spawn.call_args.kwargs["env"]["PATH"], "")
                self.assertEqual(spawn.call_args.args[0][-1], str(cap))
                worker.communicate.assert_not_called()
                worker.kill.assert_called_once()
                spawn.return_value.__exit__.assert_called_once()
                self.assertIn("termination=time_limit", log.output[0])

    def test_pdf_watchdog_kills_and_reaps_and_never_indexes_late_output(self):
        raw = training_pdf()
        output = (b"import=2000000000\ncount=3000000000\npages=1\nextract=4000000000\n"
                  b'["ready", ["private excerpt"]]')
        for code, end, reason in ((-9, 5, "time_limit"), (0, 5, "time_limit"), (-9, 4, "reader_interrupted")):
            with patch("subprocess.Popen") as spawn, patch("threading.Timer") as timer, \
                    patch.object(pdf, "perf_counter_ns", side_effect=[0, pdf.NS, end * pdf.NS, end * pdf.NS]), \
                    self.assertLogs(pdf.__name__) as log:
                worker = spawn.return_value.__enter__.return_value
                worker.returncode = code
                def communicate(input):
                    self.assertEqual(input, raw)
                    timer.return_value.start.assert_called_once()
                    if reason == "time_limit" and code:
                        timer.call_args.args[1]()
                    return output, None
                worker.communicate.side_effect = communicate
                coverage, rows = self.project(raw, "training.pdf")
                self.assertEqual((coverage[0]["status"], rows), (reason, []))
                timer.assert_called_once_with(4, worker.kill)
                if reason == "time_limit" and code:
                    worker.kill.assert_called_once()
                timer.return_value.cancel.assert_called_once()
                timer.return_value.join.assert_called_once()
                spawn.return_value.__exit__.assert_called_once()
                self.assertIn("stage=extract", log.output[0])
                self.assertIn("import_ms=1000.000 count_ms=1000.000", log.output[0])
                self.assertNotIn("private excerpt", log.output[0])
        with patch.object(pdf, "_run", return_value=(b'pages=1\n["ready", ["retried"]]\nexit=5', None)):
            coverage, rows = self.project(raw, "training.pdf")
            self.assertEqual((coverage[0]["status"], rows[0]["body"]), ("ready", "retried"))

    @skipUnless(find_spec("pypdf"), "requires locked pypdf")
    def test_pdf_memory_interrupt_while_counting_has_no_count(self):
        with patch.object(pdf, "_bounded", return_value=True), \
                patch.object(pdf.sys, "stdin", SimpleNamespace(buffer=BytesIO(training_pdf(101)))), \
                patch("pypdf.PdfReader") as reader:
            reader.return_value.is_encrypted = False
            reader.return_value.pages.__len__.side_effect = MemoryError
            count = Mock()
            self.assertEqual(pdf._parse(count), ("memory_limit", []))
            count.assert_not_called()

    @skipUnless(find_spec("pypdf"), "requires locked pypdf")
    def test_pdf_malformed_encrypted_and_stale_declared_count(self):
        from pypdf import PdfWriter
        encrypted = BytesIO()
        writer = PdfWriter()
        writer.add_blank_page(width=100, height=100)
        writer.encrypt("synthetic")
        writer.write(encrypted)
        stale = training_pdf(101).replace(b"/Count 101", b"/Count  99")
        for raw, reason in ((b"%PDF-1.4\ntruncated", "unreadable"), (encrypted.getvalue(), "encrypted"),
                            (stale, "page_limit")):
            with self.subTest(reason=reason):
                coverage, rows = self.project(raw, "training.pdf")
                self.assertEqual((coverage[0]["status"], coverage[0]["pages"], rows), (reason, 0, []))

    @skipUnless(find_spec("pypdf"), "requires locked pypdf")
    def test_pdf_memory_and_interrupted_extraction_discard_all_content(self):
        for failure, reason in ((MemoryError, "memory_limit"), (RecursionError, "recursion_limit"),
                                (InterruptedError, "reader_interrupted")):
            with self.subTest(reason=reason), patch.object(pdf, "_bounded", return_value=True), \
                    patch.object(pdf.sys, "stdin", SimpleNamespace(buffer=BytesIO(training_pdf(2)))), \
                    patch("pypdf.PdfReader") as reader:
                count = Mock()
                reader.return_value.is_encrypted = False
                first, last = Mock(), Mock()
                first.extract_text.return_value = "partial"
                last.extract_text.side_effect = failure
                reader.return_value.pages = [first, last]
                self.assertEqual(pdf._parse(count), (reason, []))
                count.assert_called_once_with(2)
                first.extract_text.assert_called_once()
