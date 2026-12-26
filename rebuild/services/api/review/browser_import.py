"""Inert UTF-8 pages and a restricted, explicitly lossy HAR 1.2 projection.

No URL is dereferenced. Resource labels describe supplied observations only.
The HAR digest addresses canonical admitted bytes, never purported wire bytes.
"""
from datetime import datetime
from hashlib import sha256
import math
import re
from urllib.parse import urljoin, urlsplit

from packages.contracts.review import browser as wire
from services.api.ai_disclosure import PRIVATE, SECRET, compact, strict_json
from services.api.errors import Problem

_SUFFIX = {"html": (".html", ".htm"), "text": (".txt",), "har": (".har", ".json")}
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_PRIVATE_FIELD = re.compile(
    r"""(?ix)\b(?:token|api[_-]?secret|refresh[_-]?token|session|sessionid|auth|signature|credential|"""
    r"""set-cookie|proxy-authorization)\s*['"]?\s*[:=]|\b(?:password|passwd|cookie)\b\s*['"]?\s*[:=]"""
    r"""|<(?:input|textarea)\b[^>]*\b(?:value\s*=|type\s*=\s*['"]?password)""")
_TIME = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-]\d\d:\d\d)", re.ASCII)
_HOST = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_PATH = re.compile(r"[/A-Za-z0-9._~-]*")
_TEXT = {"text/plain", "text/html", "text/css", "text/javascript", "text/xml", "text/csv",
         "application/json", "application/javascript", "application/xml", "application/xhtml+xml"}
_REDIRECT = {301, 302, 303, 307, 308}
_BODY_OMISSIONS = {"body_not_retained", "body_not_supplied", "encoded_body", "unsupported_mime",
                   "unsupported_charset"}
_REMOVED = {"headers", "cookies", "query", "fragment", "form"}


def _limit():
    raise Problem(413, "browser_limit", "validation",
                  "Reduce the recording, exchange count, redirect chain or retained text.")


def _safe(value):
    if (_CONTROL.search(value) or SECRET.search(value) or _PRIVATE_FIELD.search(value)
            or PRIVATE.search(re.sub("https?://", "//", value, flags=re.I))):
        raise Problem(422, "browser_sensitive", "validation",
                      "Use a sanitized copy without secrets, private details or binary content.")


def _bytes(value, limit):
    if len(value) > limit:
        _limit()
    raw = value.encode("utf-8")
    if len(raw) > limit:
        _limit()
    return raw


def _tree(value, depth=0):
    # Also inspect omitted branches. Malformed suffixes invalidate the file.
    if depth > 32:
        raise ValueError()
    if isinstance(value, dict):
        for key, item in value.items():
            key.encode("utf-8")
            _tree(item, depth + 1)
    elif isinstance(value, list):
        for item in value:
            _tree(item, depth + 1)
    elif isinstance(value, str):
        value.encode("utf-8")
    elif isinstance(value, float) and not math.isfinite(value):
        raise ValueError()


def _label(value, removed, *, base=None):
    if (type(value) is not str or not value or len(value) > wire.MAX_LABEL
            or not value.isascii() or not value.isprintable() or " " in value or "\\" in value):
        raise ValueError()
    parts = urlsplit(urljoin(base, value) if base else value)
    host = parts.hostname
    if (parts.scheme not in ("http", "https") or not host or len(host) > 253
            or parts.username is not None or not all(_HOST.fullmatch(s) for s in host.split("."))
            or not _PATH.fullmatch(parts.path) or {"..", "."}.intersection(parts.path.split("/"))):
        raise ValueError()
    if parts.query:
        removed.add("query")
    if parts.fragment:
        removed.add("fragment")
    authority = host if parts.port is None else f"{host}:{parts.port}"
    if not base and parts.netloc.lower() != authority:
        raise ValueError()
    result = f"{parts.scheme}://{authority}{parts.path or '/'}"
    _safe(result)
    return result


def _response_text(content, retain, removed, hints):
    mime = content.get("mimeType", "")
    if type(mime) is not str or len(mime) > 256 or not mime.isprintable() and mime:
        raise ValueError()
    media, *params = mime.lower().split(";")
    media = media.strip() or None
    if media and not re.fullmatch(r"[a-z0-9.+-]+/[a-z0-9.+-]+", media):
        raise ValueError()
    if media:
        _safe(media)
    body = content.get("text")
    if ("text" in content and type(body) is not str
            or "encoding" in content and type(content["encoding"]) is not str):
        raise ValueError()
    if body is None:
        # Our redacted export may explain *why* no text is present. It
        # cannot add missing content or make another field admissible.
        reason = hints & _BODY_OMISSIONS
        if len(reason) > 1:
            raise ValueError()
        removed.update(reason or {"body_not_supplied"})
    elif not retain:
        removed.add("body_not_retained")
    elif content.get("encoding"):
        removed.add("encoded_body")
    elif media not in _TEXT:
        removed.add("unsupported_mime")
    elif any(p.strip() not in ("charset=utf-8", 'charset="utf-8"', "charset=utf8") for p in params):
        removed.add("unsupported_charset")
    else:
        raw = _bytes(body, wire.BODY_BYTES)
        _safe(body)
        return media, body, len(raw), sha256(raw).hexdigest()
    return media, None, None, None


def _entry(entry, index, retain, counts):
    if type(entry) is not dict:
        raise ValueError()
    request, response = entry["request"], entry["response"]
    if type(request) is not dict or type(response) is not dict:
        raise ValueError()
    hints = entry.get("_reviewOmissions", [])
    if type(hints) is not list or len(hints) > 16 or any(type(v) is not str for v in hints):
        raise ValueError()
    hints = set(hints)
    removed = hints & _REMOVED
    for section in (request, response):
        for key in ("headers", "cookies", "queryString"):
            pairs = section.get(key, [])
            if type(pairs) is not list or any(type(pair) is not dict
                    or type(pair.get("name")) is not str or type(pair.get("value")) is not str for pair in pairs):
                raise ValueError()
            if pairs:
                removed.add("query" if key == "queryString" else key)
    if "postData" in request:
        if type(request["postData"]) is not dict:
            raise ValueError()
        removed.add("form")
    resource = _label(request["url"], removed)
    key = request["method"], resource
    counts[key] = counts.get(key, 0) + 1
    status = response["status"]
    if type(status) is not int or not (status == 0 or 100 <= status <= 599):
        raise ValueError()
    if status == 0:
        removed.add("response_unavailable")
    redirect = response.get("redirectURL", "")
    if type(redirect) is not str or redirect and status not in _REDIRECT:
        raise ValueError()
    target = _label(redirect, removed, base=resource) if redirect else None
    started = entry.get("startedDateTime")
    if "startedDateTime" in entry:
        if type(started) is not str or not _TIME.fullmatch(started):
            raise ValueError()
        datetime.fromisoformat(started)
    duration = entry.get("time")
    if type(duration) is float and duration == 0:
        duration = 0.0  # PostgreSQL numeric has a single zero.
    if "time" in entry and type(duration) not in (int, float):
        raise ValueError()
    content = response.get("content", {})
    if type(content) is not dict:
        raise ValueError()
    mime, body, size, digest = _response_text(content, retain, removed, hints)
    if status == 0 and body is not None:
        raise ValueError()
    return wire.Exchange(sequence=index + 1, occurrence=counts[key], path=f"/log/entries/{index}",
                         method=request["method"], resource=resource, status=status, started_at=started,
                         duration_ms=duration, mime=mime, redirect=target, redirect_sequence=None,
                         body=body, body_sha256=digest, body_bytes=size, omissions=sorted(removed)).model_dump()


def _recording(log, retain):
    if type(log) is not dict or log["version"] != "1.2" or type(log["entries"]) is not list:
        raise ValueError()
    entries = log["entries"]
    if len(entries) > wire.MAX_ENTRIES:
        _limit()
    counts, rows, total = {}, [], 0
    for index, entry in enumerate(entries):
        row = _entry(entry, index, retain, counts)
        total += row["body_bytes"] or 0
        if total > wire.TOTAL_BODIES:
            _limit()
        rows.append(row)
    hops = 0
    for index, row in enumerate(rows):
        if row["status"] not in _REDIRECT:
            hops = 0
            continue
        hops += 1
        if hops > wire.MAX_REDIRECTS:
            _limit()
        following = rows[index + 1] if index + 1 < len(rows) else None
        # Adjacency is evidence of a possible match only. Never infer a
        # destination when redaction could have merged two different URLs.
        if (following and row["redirect"] == following["resource"]
                and not {"query", "fragment"}.intersection(row["omissions"] + following["omissions"])):
            row["redirect_sequence"] = following["sequence"]
        else:
            row["omissions"] = sorted([*row["omissions"], "redirect_incomplete"])
            hops = 0
    return rows


def _har(rows, *, redact):
    entries = []
    for row in rows:
        content = {}
        if row["mime"] is not None:
            content["mimeType"] = row["mime"]
        omitted = set(row["omissions"])
        if row["body"] is not None:
            if redact:
                omitted.add("body_not_retained")
            else:
                content["text"] = row["body"]
        item = {
            "request": {"method": row["method"], "url": row["resource"]},
            "response": {"status": row["status"], "redirectURL": row["redirect"] or "", "content": content},
            "_reviewOmissions": sorted(omitted),
        }
        if row["started_at"] is not None:
            item["startedDateTime"] = row["started_at"]
        if row["duration_ms"] is not None:
            item["time"] = row["duration_ms"]
        entries.append(item)
    return {"log": {"version": "1.2", "creator": {"name": "OmniForge Review", "version": "1"},
                    "_reviewOmissions": ["original_har", "recording_metadata"], "entries": entries}}


def _session(kind, name, retain, input_digest, size, *, page=None, log=None):
    if (not name.isprintable() or name != name.strip() or any(c in name for c in "/\\:")
            or not name.lower().endswith(_SUFFIX[kind])):
        raise ValueError()
    _safe(name)
    if kind == "har":
        rows = _recording(log, retain)
        admitted = _bytes(compact(_har(rows, redact=False)), wire.HAR_BYTES)
        removed = {"recording_metadata", "original_har"}
        for row in rows:
            removed.update(row["omissions"])
        if sum(row["body_bytes"] or 0 for row in rows) > size:
            raise ValueError()
    else:
        admitted = _bytes(page, wire.PAGE_BYTES)
        _safe(page)
        rows, removed = [], set()
        if retain or size != len(admitted) or sha256(admitted).hexdigest() != input_digest:
            raise ValueError()
    timed = any(row["started_at"] is not None or row["duration_ms"] is not None for row in rows)
    return wire.Session(
        schema_version=1, kind=kind, name=name, origin="supplied", original="exact" if page is not None else "sanitized",
        sha256=sha256(admitted).hexdigest(), bytes=len(admitted), input_sha256=input_digest, input_bytes=size,
        retain_bodies=retain, time_basis="supplied" if timed else "unknown", omissions=sorted(removed),
        text=page, start_byte=0 if page is not None else None, end_byte=size if page is not None else None,
        exchanges=rows).model_dump(mode="json")


def parse_submission(data: dict) -> dict:
    """Preflight without retaining the submitted object, headers or raw HAR."""
    try:
        value = wire.Submission.model_validate(data)
        is_har = value.kind == "har"
        raw = _bytes(value.content, wire.HAR_BYTES if is_har else wire.PAGE_BYTES)
        if not raw:
            raise ValueError()
        log = None
        if is_har:
            document = strict_json(value.content.removeprefix("\ufeff"))
            _tree(document)
            log = document["log"]
        return _session(value.kind, value.name, value.retain_bodies, sha256(raw).hexdigest(), len(raw),
                        page=None if is_har else value.content, log=log)
    except (KeyError, TypeError, ValueError, RecursionError, OverflowError):
        pass
    raise Problem(422, "browser_format", "validation",
                  "Use UTF-8 HTML, plain text or a supported sanitized HAR 1.2 recording.")


def validate_session(session: dict) -> dict:
    """Recompute all retained ranges, ordering, labels and digests for recovery.

    For a sanitized recording the submitted byte count and digest are receipt
    metadata only. The discarded input can never be reconstructed for restore.
    """
    try:
        saved = wire.Session.model_validate(session)
        if saved.kind == "har":
            if saved.text is not None:
                raise ValueError()
            log = _har([row.model_dump() for row in saved.exchanges], redact=False)["log"]
        else:
            if saved.text is None or saved.exchanges:
                raise ValueError()
            log = None
        rebuilt = _session(saved.kind, saved.name, saved.retain_bodies, saved.input_sha256, saved.input_bytes,
                           page=saved.text, log=log)
        if compact(rebuilt) == compact(session):
            return rebuilt
    except (KeyError, TypeError, ValueError, RecursionError, OverflowError, Problem):
        pass
    raise Problem(409, "browser_integrity", "conflict", "This supplied session could not be verified.")


def redacted_har(session: dict) -> dict:
    """Return the restricted interchange profile with all response bodies removed."""
    current = validate_session(session)
    if current["kind"] != "har":
        raise Problem(422, "browser_not_har", "validation", "Select a supplied HAR recording.")
    return _har(current["exchanges"], redact=True)
