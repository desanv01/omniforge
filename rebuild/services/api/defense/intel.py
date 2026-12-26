"""Saved KEV and case inventory snapshots. No network, file, clock or database access.

The case owner supplies verified original bytes and serializes cursor changes in
the same transaction as the append. Store compact(view), never the text of a
whole catalog. Replay the approved association before presenting item details.
"""
from datetime import date, timedelta
from hashlib import sha256
import json
import re
from uuid import UUID

from packages.contracts.detection.asset_inventory_reconciliation import MAX_ASSETS, MAX_ASSERTIONS
from .engine_inputs import EngineError, digest, encoded, instant_utc


MAX_BYTES = 25 << 20
MAX_ADVISORIES = 8192
MAX_RECEIPT = 2560 << 10
MAX_VIEW = 40 << 20
STALE_AFTER = timedelta(days=30)
_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
_ASSET = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,99}")
_HASH = re.compile(r"[0-9a-f]{64}")
_PUBLISHER = {"kev": "CISA KEV", "inventory": "Case inventory"}
_CHANGES = ("added", "updated", "withdrawn", "reappeared")
_REVIEW = ("new", "reviewing", "relevant", "dismissed", "needs_evidence")
_BASES = ("observed", "inferred", "owner_entered")
_UNKNOWN = {"unknown", "unspecified", "n/a", "not known", "not reported", "-", "?"}


def _need(ok, code="invalid_intel", status=422):
    if not ok:
        raise EngineError(code, status)


def _fields(obj, required, optional=()):
    _need(type(obj) is dict and all(type(k) is str for k in obj)
          and required <= obj.keys() <= required.union(optional))


def _text(value, limit, *, prose=False):
    _need(type(value) is str and len(value) <= limit and value.strip())
    _need(all(c.isprintable() or prose and c in "\n\r\t\u00a0" for c in value))
    _need(len(value.encode()) <= limit and (prose or value == value.strip()))
    return value


def _day(value):
    _need(type(value) is str and len(value) == 10)
    try:
        if date.fromisoformat(value).isoformat() == value:
            return value
    except ValueError:
        pass
    raise EngineError("invalid_intel_date")


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        _need(key not in result, "duplicate_intel_key")
        result[key] = value
    return result


def _invalid_number(_):
    raise EngineError("invalid_intel_number")


def _decode(original):
    _need(type(original) is bytes and original)
    _need(len(original) <= MAX_BYTES, "intel_too_large", 413)
    # Bound the number of containers and entries before allocating JSON lists.
    # Count only structural characters outside strings, including escaped quotes.
    quoted = False
    depth = entries = 0
    for token in re.finditer(rb'\\.|["{}\[\],]', original):
        mark = token[0]
        if mark == b'"':
            quoted = not quoted
        elif not quoted:
            if mark in (b"{", b"["):
                depth += 1
            elif mark in (b"}", b"]"):
                depth -= 1
            entries += 1
            _need(0 <= depth <= 5 and entries <= 400_000, "intel_structure_limit", 413)
    try:
        return json.loads(original.decode("utf-8-sig"), object_pairs_hook=_pairs,
                          parse_constant=_invalid_number, parse_float=_invalid_number)
    except EngineError:
        raise
    except (ValueError, RecursionError, OverflowError):
        pass
    raise EngineError("invalid_intel_json")


def _origin(pin):
    _fields(pin, {"association_id", "association_revision", "sha256"})
    key = pin["association_id"]
    revision = pin["association_revision"]
    _need(type(key) is str and len(key) == 36 and type(revision) is int and 1 <= revision <= 2147483647
          and type(pin["sha256"]) is str and _HASH.fullmatch(pin["sha256"]))
    try:
        parsed = UUID(key)
    except ValueError:
        parsed = None
    _need(parsed is not None and parsed.int and str(parsed) == key)
    return pin.copy()


def _version(kind, value):
    if kind == "inventory":
        _need(type(value) is int and 1 <= value <= 2147483647)
        return value
    _need(type(value) is str and re.fullmatch(r"[0-9]{4}\.[0-9]{2}\.[0-9]{2}(?:\.[0-9]{1,6})?", value))
    return _day(value[:10].replace(".", "-")), int(value[11:] or "0")


def _advisory(row, released):
    _fields(row, {"cveID", "vendorProject", "product", "vulnerabilityName", "dateAdded",
                  "shortDescription", "requiredAction", "dueDate", "knownRansomwareCampaignUse"},
            {"notes", "cwes"})
    key = row["cveID"]
    _need(type(key) is str and _CVE.fullmatch(key))
    added, due = _day(row["dateAdded"]), _day(row["dueDate"])
    notes = row.get("notes", "")
    if notes != "":
        _text(notes, 8192, prose=True)
    weaknesses = row.get("cwes", [])
    _need(type(weaknesses) is list and len(weaknesses) <= 32 and
          all(type(c) is str and re.fullmatch(r"CWE-[0-9]{1,7}", c) for c in weaknesses)
          and len(set(weaknesses)) == len(weaknesses))
    _need(row["knownRansomwareCampaignUse"] in ("Known", "Unknown"))
    # Excerpts and reference strings are inert. Never interpret a link as a
    # request, an instruction or proof of which publisher supplied the file.
    references = list(dict.fromkeys(re.findall(r"""https?://[^\s<>"';]+""", notes)))
    _need(len(references) <= 32 and all(len(ref.encode()) <= 2048 for ref in references))
    return key, {
        "title": _text(row["vulnerabilityName"], 1024, prose=True),
        "vendor": _text(row["vendorProject"], 256), "product": _text(row["product"], 512),
        "date_added": added, "due_date": due,
        "excerpt": _text(row["shortDescription"], 16384, prose=True),
        "required_action": _text(row["requiredAction"], 8192, prose=True),
        "ransomware": row["knownRansomwareCampaignUse"], "notes": notes, "references": references,
        "cwes": sorted(weaknesses), "severity": None, "display_severity": "unknown",
        "date_disputed": added > released or due < added,
    }


def _kev(doc):
    _fields(doc, {"title", "catalogVersion", "dateReleased", "count", "vulnerabilities"})
    rows = doc["vulnerabilities"]
    _need(type(rows) is list and type(doc["count"]) is int and 0 < len(rows) == doc["count"],
          "incomplete_catalog")
    _need(len(rows) <= MAX_ADVISORIES, "intel_too_large", 413)
    version = doc["catalogVersion"]
    _version("kev", version)
    released = instant_utc(doc["dateReleased"])[0].date().isoformat()
    items = {}
    for row in rows:
        key, content = _advisory(row, released)
        _need(key not in items, "duplicate_advisory")
        items[key] = content
    return _text(doc["title"], 512, prose=True), version, doc["dateReleased"], items


def _inventory(doc):
    _fields(doc, {"schema_version", "revision", "captured_at", "assertions"})
    _need(type(doc["schema_version"]) is int and doc["schema_version"] == 1)
    version = _version("inventory", doc["revision"])
    captured = instant_utc(doc["captured_at"])
    rows = doc["assertions"]
    _need(type(rows) is list and 0 < len(rows) <= MAX_ASSETS * MAX_ASSERTIONS, "invalid_inventory")
    items = {}
    for row in rows:
        _fields(row, {"asset_id", "vendor", "product", "version", "basis", "observed_at", "source"})
        key = row["asset_id"]
        _need(type(key) is str and _ASSET.fullmatch(key) and row["basis"] in _BASES, "invalid_inventory")
        for field, limit in (("vendor", 256), ("product", 512), ("version", 128)):
            if row[field] is not None:
                _text(row[field], limit)
        _text(row["source"], 256)
        _need(instant_utc(row["observed_at"]) <= captured, "inventory_clock_conflict")
        assertions = items.setdefault(key, {"assertions": []})["assertions"]
        _need(len(items) <= MAX_ASSETS and len(assertions) < MAX_ASSERTIONS, "inventory_limit", 413)
        _need(row not in assertions, "duplicate_assertion")
        assertions.append(row)
    for item in items.values():
        item["assertions"].sort(key=encoded)
    return "Case inventory", version, doc["captured_at"], items


def _item_digest(kind, key, revision, withdrawn, content):
    return digest(["defense-intel-item-v1", kind, key, revision, withdrawn, content])


def _cursor(data):
    return digest(["defense-intel-cursor-v1", {k: v for k, v in data.items() if k not in ("digest", "items")}])


def compact(view: dict) -> dict:
    """Detach a bounded cursor for storage in the case log. The digest is not authorization."""
    _fields(view, {"schema_version", "kind", "publisher", "title", "origin", "source_version", "source_at",
                   "retrieved_at", "heads", "changes", "digest"}, {"items"})
    kind = view["kind"]
    _need(type(kind) is str and kind in _PUBLISHER and view["publisher"] == _PUBLISHER[kind] and
          type(view["schema_version"]) is int and view["schema_version"] == 1)
    _origin(view["origin"])
    _version(kind, view["source_version"])
    _text(view["title"], 512, prose=True)
    _need(instant_utc(view["source_at"]) <= instant_utc(view["retrieved_at"]))
    heads = view["heads"]
    _need(type(heads) is dict and 1 <= len(heads) <= MAX_ADVISORIES)
    for key, head in heads.items():
        _need(type(key) is str and (_CVE if kind == "kev" else _ASSET).fullmatch(key)
              and type(head) is list and len(head) == 3 and type(head[0]) is int
              and 1 <= head[0] <= 2147483647 and type(head[1]) is bool
              and type(head[2]) is str and _HASH.fullmatch(head[2]))
    _fields(view["changes"], set(_CHANGES))
    seen = set()
    for change, keys in view["changes"].items():
        _need(type(keys) is list and len(keys) <= len(heads) and
              all(type(k) is str and k in heads and heads[k][1] == (change == "withdrawn") for k in keys)
              and sorted(set(keys)) == keys and not seen.intersection(keys))
        seen.update(keys)
    _need(view["digest"] == _cursor(view), "intel_cursor_conflict", 409)
    raw = encoded({k: v for k, v in view.items() if k != "items"})
    _need(len(raw) <= MAX_RECEIPT, "intel_too_large", 413)
    return json.loads(raw)


def _materialize(receipt, contents):
    items = []
    for key, (revision, withdrawn, seal) in sorted(receipt["heads"].items()):
        content = contents.get(key)
        _need(withdrawn == (content is None) and seal == _item_digest(
            receipt["kind"], key, revision, withdrawn, content), "intel_cursor_conflict", 409)
        items.append({"id": key, "revision": revision, "withdrawn": withdrawn, "digest": seal,
                      **(content or {})})
    _need(contents.keys() <= receipt["heads"].keys(), "intel_cursor_conflict", 409)
    view = {**receipt, "items": items}
    _need(len(encoded(view)) <= MAX_VIEW, "intel_too_large", 413)
    return view


def snapshot(original: bytes, *, kind: str, origin: dict, retrieved_at: str, previous=None) -> dict:
    """Validate a whole supplied snapshot before proposing any cursor change.

    A withdrawal means absence from the next complete admitted file. The old
    payload remains on the prior association, and its identity stays reserved.
    """
    _need(type(kind) is str and kind in _PUBLISHER)
    origin = _origin(origin)
    _need(type(original) is bytes and len(original) <= MAX_BYTES, "intel_too_large", 413)
    _need(sha256(original).hexdigest() == origin["sha256"], "intel_origin_conflict", 409)
    title, version, source_at, contents = (_kev if kind == "kev" else _inventory)(_decode(original))
    when = instant_utc(retrieved_at)
    source_time = instant_utc(source_at)
    _need(source_time <= when, "intel_clock_conflict")
    prior = {}
    if previous is not None:
        old = compact(previous)
        _need(old["kind"] == kind, "intel_cursor_conflict", 409)
        if old["origin"]["sha256"] == origin["sha256"]:
            _need((old["title"], old["source_version"], old["source_at"]) == (title, version, source_at),
                  "intel_cursor_conflict", 409)
            return _materialize(old, contents)
        _need(when >= instant_utc(old["retrieved_at"]) and source_time >= instant_utc(old["source_at"])
              and _version(kind, version) > _version(kind, old["source_version"]), "stale_intel", 409)
        prior = old["heads"]
    keys = set(prior).union(contents)
    _need(len(keys) <= MAX_ADVISORIES, "intel_too_large", 413)
    changes = {action: [] for action in _CHANGES}
    heads = {}
    for key in sorted(keys):
        content = contents.get(key)
        withdrawn = content is None
        revision, retired, before = prior.get(key, (0, False, None))
        if not revision or _item_digest(kind, key, revision, withdrawn, content) != before:
            if not revision:
                action = "added"
            elif withdrawn:
                action = "withdrawn"
            elif retired:
                action = "reappeared"
            else:
                action = "updated"
            changes[action].append(key)
            revision += 1
            before = _item_digest(kind, key, revision, withdrawn, content)
        heads[key] = [revision, withdrawn, before]
    receipt = {"schema_version": 1, "kind": kind, "publisher": _PUBLISHER[kind], "title": title,
               "origin": origin, "source_version": version, "source_at": source_at,
               "retrieved_at": retrieved_at, "heads": heads, "changes": changes}
    receipt["digest"] = _cursor(receipt)
    return _materialize(compact(receipt), contents)


def replay(original: bytes, *, receipt: dict) -> dict:
    """Rebuild current descriptions from the original associated with this sealed cursor."""
    pin = compact(receipt)
    return snapshot(original, kind=pin["kind"], origin=pin["origin"], retrieved_at=pin["retrieved_at"],
                    previous=pin)


def review_state(item: dict, latest_digest=None, latest_state=None) -> str:
    """A decision belongs to exactly one item revision. Keep its history separately."""
    _checked_item(item, "kev")
    if item["withdrawn"]:
        return "withdrawn"
    if latest_digest is None and latest_state is None:
        return "new"
    _need(type(latest_digest) is str and _HASH.fullmatch(latest_digest) and latest_state in _REVIEW)
    return latest_state if item.get("digest") == latest_digest else "new"


def _checked_item(item, kind):
    _need(type(item) is dict and {"id", "revision", "digest", "withdrawn"} <= item.keys())
    key, revision, withdrawn = item["id"], item["revision"], item["withdrawn"]
    pattern = _CVE if kind == "kev" else _ASSET
    _need(type(key) is str and pattern.fullmatch(key) and type(revision) is int
          and 1 <= revision <= 2147483647 and type(withdrawn) is bool)
    content = {k: v for k, v in item.items() if k not in ("id", "revision", "withdrawn", "digest")}
    _need(bool(content) != withdrawn and item["digest"] == _item_digest(
        kind, key, revision, withdrawn, content or None), "intel_cursor_conflict", 409)
    return [revision, withdrawn, item["digest"]]


def _known(value):
    return value is not None and value.casefold() not in _UNKNOWN


def _support(row, vendor, product):
    """Only normalized whole names qualify. A known mismatch excludes that assertion."""
    if not _known(vendor) or not _known(product):
        return "unknown"
    known = _known(row["vendor"]) and _known(row["product"])
    if (_known(row["vendor"]) and row["vendor"].casefold() != vendor or
            _known(row["product"]) and row["product"].casefold() != product):
        return "unrelated"
    return "exact" if known else "unknown"


def _hint(asset, vendor, product, now):
    rows = asset["assertions"]
    exact, possible = [], []
    for row in rows:
        match = _support(row, vendor, product)
        if match == "exact":
            exact.append(row)
        elif match == "unknown":
            possible.append(row)
    relevant = exact or possible
    # Never join a product from one source to a version asserted for another.
    versions = sorted({row["version"] for row in exact if _known(row["version"])})
    evidence = relevant or rows
    stale = any((now[0] - stamp, now[1]) >= (STALE_AFTER, nanos)
                for stamp, nanos in (instant_utc(row["observed_at"]) for row in evidence))
    if not relevant:
        status = "unrelated"
    elif len(versions) > 1:
        status = "conflict"
    elif stale:
        status = "stale"
    elif not exact or any(not _known(row["version"]) for row in exact):
        status = "unknown"
    else:
        status = "product_hint"
    return {"asset_id": asset["id"], "digest": asset["digest"], "revision": asset["revision"],
            "status": status, "versions": versions, "basis": sorted({row["basis"] for row in evidence}),
            "stale": stale, "applicability": "unknown", "assertions": [row.copy() for row in evidence]}


def hints(advisory: dict, inventory: dict | None, *, as_of: str) -> list[dict]:
    """Compare one replayed item locally. No results authorize a link or establish exposure."""
    _checked_item(advisory, "kev")
    now = instant_utc(as_of)
    if inventory is None or advisory["withdrawn"]:
        return []
    pin = compact(inventory)
    rows = inventory.get("items")
    _need(pin["kind"] == "inventory" and type(rows) is list and len(rows) == len(pin["heads"]))
    _need(now >= instant_utc(pin["retrieved_at"]), "inventory_clock_conflict")
    vendor, product = advisory["vendor"].casefold(), advisory["product"].casefold()
    results = []
    for key, asset in zip(sorted(pin["heads"]), rows):
        _need(_checked_item(asset, "inventory") == pin["heads"][key] and asset["id"] == key,
              "intel_cursor_conflict", 409)
        if not asset["withdrawn"]:
            results.append(_hint(asset, vendor, product, now))
    _need(len(results) <= MAX_ASSETS, "inventory_limit", 413)
    return results
