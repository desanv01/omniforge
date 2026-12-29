"""Synthetic isolated-reader and all-or-nothing page regressions."""
from importlib.util import find_spec
from io import BytesIO
from types import SimpleNamespace
from unittest import TestCase, skipUnless
from unittest.mock import Mock, patch

from services.api.workbench import documents_pdf as pdf
from tests.contracts.workbench.test_documents import training_pdf


class PdfIntegrity(TestCase):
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
        for phase in ("spawn", "startup", "import", "count", "extract", "serialize", "exit"):
            self.assertRegex(log.output[0], rf"\b{phase}_ms=\d+\.\d+")
        self.assertNotIn("Training excerpt", log.output[0])
