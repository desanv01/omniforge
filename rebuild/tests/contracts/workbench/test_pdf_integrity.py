"""Synthetic isolated-reader and all-or-nothing page regressions."""
from importlib.util import find_spec
from io import BytesIO
from types import SimpleNamespace
from unittest import TestCase, skipUnless
from unittest.mock import Mock, patch

from services.api.workbench import documents_pdf as pdf
from tests.contracts.workbench.test_documents import training_pdf


class PdfIntegrity(TestCase):
    def test_windows_parser_rejects_wrong_interpreter_or_missing_venv_path(self):
        with patch.object(pdf.sys, "_base_executable", "foreign-python.exe", create=True):
            with self.assertRaises(ValueError):
                pdf._windows_runtime()
        with patch.object(pdf.sys, "path", []):
            with self.assertRaises(ValueError):
                pdf._windows_runtime()

    @skipUnless(pdf.os.name == "nt", "Windows venv launcher")
    def test_windows_direct_worker_uses_only_the_current_isolated_runtime(self):
        base, site = pdf._windows_runtime()
        self.assertIn(site, pdf.sys.path)
        self.assertNotEqual(base, pdf.sys.executable)
        with patch("subprocess.Popen", side_effect=OSError) as spawn:
            self.assertEqual(pdf.extract(training_pdf(2), 5), ("extractor_unavailable", []))
        command = spawn.call_args.args[0]
        self.assertEqual(command[:4], [base, "-I", "-S", "-B"])
        self.assertEqual(command[-2], site)
        self.assertEqual(spawn.call_args.kwargs["env"]["PATH"], "")
        with patch.object(pdf.sys, "_base_executable", "foreign-python.exe"), patch("subprocess.Popen") as spawn:
            self.assertEqual(pdf.extract(training_pdf(2), 5), ("extractor_unavailable", []))
            spawn.assert_not_called()

    def test_watchdog_time_is_never_charged_to_an_unfinished_import(self):
        transcript = b"init=1,1\njob=2,2\ninput=3,3\nadmit=4,4\nsearch=5,5\nimport=6,6\n"
        for tail in (b"", b"reader=7,", b"serialize=9,9\n"):
            with self.subTest(tail=tail), patch.object(pdf, "_run", return_value=(transcript + tail, "time_limit")), \
                    self.assertLogs(pdf.__name__) as log:
                self.assertEqual(pdf.extract(training_pdf(2), 5), ("time_limit", []))
            self.assertNotIn("import_ms=", log.output[0])
            self.assertNotIn("import_cpu_ms=", log.output[0])
            self.assertIn("search_cpu_ms=", log.output[0])
            self.assertNotIn("Training excerpt", log.output[0])

    def test_parent_validation_shares_the_deadline_and_refuses_memory_failure(self):
        response = b'pages=1\n["ready",["prefix"]]\nexit=8'
        with patch.object(pdf, "_run", return_value=(response, None)):
            with patch.object(pdf, "perf_counter_ns", side_effect=[0, pdf.NS + 1_000_000]), \
                    self.assertLogs(pdf.__name__) as log:
                self.assertEqual(pdf.extract(training_pdf(), 1), ("time_limit", []))
            self.assertIn("overrun_ms=1.000", log.output[0])
            with patch.object(pdf, "_decode", side_effect=MemoryError):
                self.assertEqual(pdf.extract(training_pdf(), 1), ("memory_limit", []))

    def test_late_start_counts_cleanup_after_process_exit(self):
        with patch("subprocess.Popen") as spawn, patch.object(pdf, "perf_counter_ns",
                side_effect=[0, pdf.NS + 1, pdf.NS + 3_000_000]), patch.object(
                pdf.time, "perf_counter_ns", side_effect=[0, pdf.NS + 2_000_000]), self.assertLogs(pdf.__name__) as log:
            self.assertEqual(pdf.extract(training_pdf(), 1), ("time_limit", []))
        spawn.return_value.__enter__.return_value.kill.assert_called_once()
        spawn.return_value.__exit__.assert_called_once()
        self.assertIn("cleanup_overrun_ms=2.000", log.output[0])

    def test_failed_watchdog_allocation_kills_and_reaps_worker(self):
        with patch("subprocess.Popen") as spawn, patch("threading.Timer", side_effect=MemoryError):
            self.assertEqual(pdf.extract(training_pdf(), 5), ("memory_limit", []))
            worker = spawn.return_value.__enter__.return_value
            worker.kill.assert_called_once()
            worker.communicate.assert_not_called()
            spawn.return_value.__exit__.assert_called_once()

    def test_only_a_complete_worker_reply_can_publish_text(self):
        body = b'pages=1\n["ready",["prefix"]]'
        for tail in (b"", b"\nexit=", b"\nexit=bad", b"\nexit=8\ntrailing"):
            with self.subTest(tail=tail):
                self.assertEqual(pdf._decode(body + tail, None, {}), ("extractor_unavailable", [], 1))
        self.assertEqual(pdf._decode(body + b"\nexit=8", None, {}), ("ready", ["prefix"], 1))
        self.assertEqual(pdf._decode(body + b"\nexit=8", "time_limit", {}), ("time_limit", [], 1))

    def test_expired_between_pages_does_not_start_another_extraction(self):
        reader = Mock(__version__=pdf.VERSION)
        first, second = Mock(), Mock()
        first.extract_text.return_value = "prefix"
        reader.PdfReader.return_value = SimpleNamespace(is_encrypted=False, pages=[first, second])
        with patch.object(pdf, "_bounded", return_value=True), \
                patch.object(pdf.sys, "stdin", SimpleNamespace(buffer=BytesIO(training_pdf(2)))), \
                patch.object(pdf.sys, "stdout", SimpleNamespace(buffer=BytesIO())), \
                patch.dict(pdf.sys.modules, {"pypdf": reader}), \
                patch.object(pdf, "perf_counter_ns", side_effect=[1, 2, 3, 4, 5]):
            self.assertEqual(pdf._parse(deadline=5), ("time_limit", []))
        first.extract_text.assert_called_once()
        second.extract_text.assert_not_called()

    def test_short_or_extra_page_iterator_never_publishes_a_prefix(self):
        for claimed in (1, 3):
            class Pages(list):
                def __len__(self):
                    return claimed

            pages = Pages([Mock(), Mock()])
            for page in pages:
                page.extract_text.return_value = "valid"
            reader = Mock(__version__=pdf.VERSION)
            reader.PdfReader.return_value = SimpleNamespace(is_encrypted=False, pages=pages)
            with self.subTest(claimed=claimed), patch.object(pdf, "_bounded", return_value=True), \
                    patch.object(pdf.sys, "stdin", SimpleNamespace(buffer=BytesIO(training_pdf(2)))), \
                    patch.dict(pdf.sys.modules, {"pypdf": reader}):
                self.assertEqual(pdf._parse(), ("unreadable", []))
            if claimed == 1:
                pages[1].extract_text.assert_not_called()

    def test_page_exception_or_invalid_text_drops_every_page(self):
        for last in (ValueError("malformed"), "bad\0page", None):
            reader = Mock(__version__=pdf.VERSION)
            first, second = Mock(), Mock()
            first.extract_text.return_value = "prefix"
            second.extract_text.side_effect = [last]
            reader.PdfReader.return_value = SimpleNamespace(is_encrypted=False, pages=[first, second])
            with self.subTest(last=last), patch.object(pdf, "_bounded", return_value=True), \
                    patch.object(pdf.sys, "stdin", SimpleNamespace(buffer=BytesIO(training_pdf(2)))), \
                    patch.dict(pdf.sys.modules, {"pypdf": reader}):
                self.assertEqual(pdf._parse(), ("unreadable", []))
                first.extract_text.assert_called_once()

    def test_incomplete_pages_are_refused_even_on_clean_exit(self):
        for last in (b'null', b'"bad\\u0000page"'):
            payload = b'pages=2\n["ready",["prefix",' + last + b']]\nexit=50'
            self.assertEqual(pdf._decode(payload, None, {}), ("extractor_unavailable", [], 2))
            self.assertEqual(pdf._decode(payload, "reader_interrupted", {}), ("reader_interrupted", [], 2))

    @skipUnless(find_spec("pypdf"), "requires locked pypdf")
    def test_deadline_empty_malformed_and_successful_retry(self):
        raw = training_pdf()
        self.assertEqual(pdf.extract(raw, 0.000001), ("time_limit", []))
        for invalid in (b"", training_pdf(0), b"%PDF-1.4\nstartxref\n0\n%%EOF", raw[:-20]):
            self.assertEqual(pdf.extract(invalid, 5), ("unreadable", []))
        with self.assertLogs(pdf.__name__) as log:
            status, pages = pdf.extract(raw, 5)
        self.assertEqual(status, "ready")
        self.assertEqual(len(pages), 1)
        self.assertIn("Training excerpt", pages[0])
        for phase in ("admission", "spawn", "startup", "init", "job", "input", "admit", "import", "import_cpu",
                      "reader", "count", "extract", "serialize", "flush", "exit", "reap", "cleanup_overrun"):
            self.assertRegex(log.output[0], rf"\b{phase}_ms=\d+\.\d+")
        self.assertNotIn("Training excerpt", log.output[0])
        self.assertNotIn(pdf.sys.executable, log.output[0])
