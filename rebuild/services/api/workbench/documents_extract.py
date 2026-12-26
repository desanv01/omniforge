"""Strict local text projections. Byte positions always address the unchanged original."""
import csv
from hashlib import sha256
from io import StringIO
import re
from time import monotonic
from uuid import UUID

from services.api.contracts import ArtifactAssociation
from . import documents_pdf

MAX_DOCUMENTS = 32
MAX_BYTES = 8 << 20
MAX_PASSAGES = 16384
PASSAGE_BYTES = 1536
_CONTROLS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
_FORMATS = {"txt": "text", "md": "markdown", "markdown": "markdown", "csv": "csv", "pdf": "pdf"}


class DocumentError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__("Document research unavailable")


def require(value, code="invalid_selection"):
    if not value:
        raise DocumentError(code)


def current(check):
    result = check()
    require(result is True or result is None, "cancelled")


def selection(case_id, selected):
    require(type(selected) in (tuple, list) and 1 <= len(selected) <= MAX_DOCUMENTS)
    total, seen, docs = 0, set(), []
    for pair in selected:
        require(type(pair) in (tuple, list) and len(pair) == 2)
        origin, raw = pair
        require(isinstance(origin, ArtifactAssociation) and origin.case_id == case_id
                and origin.publication_status == "committed" and 1 <= origin.revision <= 2147483647
                and origin.id.int and origin.source_id.int and origin.id not in seen
                and type(raw) is bytes and len(raw) == origin.bytes)
        total += len(raw)
        require(total <= MAX_BYTES, "selection_limit")
        require(sha256(raw).hexdigest() == origin.sha256, "original_changed")
        seen.add(origin.id)
        docs.append((dict(association_id=str(origin.id), source_id=str(origin.source_id),
                          association_revision=origin.revision, sha256=origin.sha256,
                          bytes=origin.bytes, name=origin.original_name), raw))
    return sorted(docs, key=lambda pair: pair[0]["association_id"])


def _parts(value, start_text, start_byte, page, row):
    """Prefer a nearby whitespace boundary without splitting UTF-8 code points."""
    raw = value.encode()
    at = 0
    while at < len(raw):
        end = min(at + PASSAGE_BYTES, len(raw))
        if end < len(raw):
            cut = max(raw.rfind(mark, end - PASSAGE_BYTES // 4, end) for mark in (b" ", b"\n", b"\t"))
            if cut >= 0:
                end = cut + 1
            while raw[end] & 0xc0 == 0x80:
                end -= 1
        body = raw[at:end].decode()
        yield dict(page=page, row_number=row, start_text=start_text,
                   start_byte=start_byte + at if start_byte is not None else None, body=body)
        start_text += len(body)
        at = end


def _csv(text):
    # Keep raw quotes and original line endings. csv.reader identifies logical
    # record boundaries, including a field containing multiple physical lines.
    bom = int(text.startswith("\ufeff"))
    file = StringIO(text[bom:], newline="")
    chars = offset = 0
    for number, _ in enumerate(csv.reader(file, strict=True), 1):
        end = file.tell() + bom
        value = text[chars:end]
        yield from _parts(value, chars, offset, None, number)
        offset += len(value.encode())
        chars = end


def _extract(doc, raw, deadline, check):
    suffix = doc["name"].rpartition(".")[-1].lower()
    kind = _FORMATS.get(suffix)
    doc.update(extractor=f"{kind}-utf8-v1" if kind else "none", pages=0,
               no_text_pages=[], unreadable_pages=[], status="ready")
    if not kind:
        doc["status"] = "unsupported_format"
        return
    if kind == "pdf":
        doc["extractor"] = "pypdf-" + documents_pdf.VERSION
        status, pages = documents_pdf.extract(raw, deadline - monotonic())
        current(check)
        doc.update(status=status, pages=len(pages))
        for index, value in enumerate(pages, 1):
            if value is None or _CONTROLS.search(value):
                doc["unreadable_pages"].append(index)
            elif not value.strip():
                doc["no_text_pages"].append(index)
            else:
                yield from _parts(value, 0, None, index, None)
        omitted = len(doc["unreadable_pages"]) + len(doc["no_text_pages"])
        if omitted:
            doc["status"] = ("partial" if omitted < len(pages) else
                             "unreadable" if doc["unreadable_pages"] else "no_text_or_scan")
        return
    try:
        text = raw.decode("utf-8")
    except UnicodeError:
        doc["status"] = "unsupported_encoding"
        return
    if _CONTROLS.search(text):
        doc["status"] = "unsupported_encoding"
    elif not text.strip():
        doc["status"] = "no_text"
    elif kind == "csv" and text.count(",") > 262144:
        doc["status"] = "csv_limit"
    elif kind == "csv":
        yield from _csv(text)
    else:
        yield from _parts(text, 0, 0, None, None)


def extract(docs, check):
    deadline = monotonic() + 15
    rows, coverage, total = [], [], 0
    for metadata, raw in docs:
        current(check)
        doc = metadata.copy()
        first, before = len(rows), total
        try:
            for part in _extract(doc, raw, deadline, check):
                if len(rows) % 256 == 0:
                    current(check)
                total += len(part["body"].encode())
                if len(rows) >= MAX_PASSAGES or total > MAX_BYTES:
                    doc["status"] = "passage_limit" if len(rows) >= MAX_PASSAGES else "text_limit"
                    break
                rows.append(dict(part, ordinal=len(rows), association_id=UUID(doc["association_id"])))
        except csv.Error:
            doc["status"] = "invalid_csv"
        if doc["status"] not in ("ready", "partial"):
            del rows[first:]
            total = before
        coverage.append(dict(doc, passages=len(rows) - first))
    current(check)
    return coverage, rows
