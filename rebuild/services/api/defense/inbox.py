"""Case-local saved snapshots and voluntary links. No publisher or asset I/O.

The original is already a committed case association. Parsing and projecting
that original runs outside the case lock. Before publishing a result, verify
the same owner, case revision, immutable heads and selected originals again.
"""
from collections import defaultdict
from contextlib import contextmanager
from datetime import date, datetime, timezone
from hashlib import sha256
import json
import re
from typing import Callable

from sqlalchemy import text

from . import inbox_models as wire
from . import intel, store
from .contracts import Origin
from .engine_inputs import encoded, instant_utc
from .store import Session, corrupt, message, stale, unavailable


KINDS = ("intel_kev", "intel_inventory", "intel_review")
_TITLES = {"kev": "Saved KEV catalog", "inventory": "Saved inventory"}
_PRIORITY = {"urgent": 0, "high": 1, "normal": 2, None: 2, "low": 3}


def _origin(body):
    return Origin.model_validate_json(encoded(body["origin"]))


def _decision(row, saved):
    return wire.Decision(**saved.model_dump(), decision_id=row["id"], created_at=row["created_at"],
                         revision=row["revision"], decision_sha256=row["digest"])


def _id(entry):
    return entry[0]["id"] if entry else None


def _asset(inventory, key):
    head = inventory[1]["heads"].get(key) if inventory and key else None
    return head[2] if head and not head[1] else None


def _check_link(row, previous):
    if (row["parent_id"] != _id(previous) or
            row["series_id"] != (previous[0]["series_id"] if previous else row["id"]) or
            row["revision"] != (previous[0]["revision"] + 1 if previous else 1) or
            row["revision"] > 256 or previous and row["created_at"] < previous[0]["created_at"]):
        corrupt()


class _History:
    """A single owner has one series per feed and one decision series per CVE."""

    def __init__(self, entries):
        self.feeds = {"kev": [], "inventory": []}
        self.entries = {}
        self.reviews = defaultdict(list)
        if len(entries) > store.MAX_ENTRIES:
            corrupt()
        scope = set()
        for row, body in sorted(entries, key=lambda pair: pair[0]["revision"]):
            scope.add((row["case_id"], row["owner_id"]))
            if (len(scope) != 1 or row["id"] in self.entries or row["kind"] not in KINDS or
                    "body" in row and bytes(row["body"]) != encoded(body) or
                    store.entry_digest(row, body) != row["digest"]):
                corrupt()
            self.entries[row["id"]] = row, body
            if row["kind"] != "intel_review":
                cursor = intel.compact(body)
                kind = cursor["kind"]
                if (encoded(cursor) != encoded(body) or row["kind"] != "intel_" + kind or
                        row["title"] != _TITLES[kind]):
                    corrupt()
                _check_link(row, self.latest(kind))
                self.feeds[kind].append((row, cursor))

        # Index all snapshots first. A decision may pin a later feed revision
        # than its own independent series number.
        for row, body in self.entries.values():
            if row["kind"] == "intel_review":
                saved = wire.SavedReview.model_validate_json(encoded(body))
                prior = self.reviews[saved.id]
                previous = prior[-1] if prior else None
                _check_link(row, previous)
                if (saved.previous_id != _id(previous) or row["title"] != "Review " + saved.id or
                        encoded(saved.model_dump(mode="json")) != encoded(body)):
                    corrupt()
                _validate_text(saved)
                snapshot = self._pinned("kev", saved.snapshot_id, row)
                inventory = self._pinned("inventory", saved.inventory_id, row)
                head = snapshot[1]["heads"].get(saved.id)
                asset = _asset(inventory, saved.asset_id)
                if (not head or head[1] or head[2] != saved.item_digest or
                        asset != saved.asset_digest or saved.asset_id and not asset):
                    corrupt()
                prior.append((row, _decision(row, saved)))

    def latest(self, kind):
        values = self.feeds[kind]
        return values[-1] if values else None

    def _pinned(self, kind, key, row):
        values = self.feeds[kind]
        index = 0
        entry = None
        if key is not None:
            entry = self.entries.get(key)
            if (not entry or entry[0]["kind"] != "intel_" + kind or
                    entry[0]["created_at"] > row["created_at"]):
                corrupt()
            index = entry[0]["revision"]
        if index < len(values) and values[index][0]["created_at"] < row["created_at"]:
            corrupt()
        return entry


def _validate_text(value):
    message(value.reason, "reason")
    if value.note is not None:
        message(value.note, "note")


def _checked(entries):
    try:
        return _History(entries)
    except (ValueError, KeyError, TypeError, RecursionError, OverflowError):
        pass
    corrupt()


def validate_history(history, read_origin: Callable[[Origin], bytes]) -> None:
    """Replay all inbox (row, decoded body) pairs from a single package.

    The caller scopes these rows and the original reader to the same case
    and owner. Rebuild each cursor from its predecessor, never from its own
    claims about prior revisions, and verify each selected finding.
    """
    index = _checked(history)
    verified = set()
    try:
        for kind, entries in index.feeds.items():
            previous = None
            for _, body in entries:
                if previous and previous["origin"]["sha256"] == body["origin"]["sha256"]:
                    corrupt()
                pin = _origin(body)
                view = intel.snapshot(read_origin(pin), kind=kind, origin=body["origin"],
                                      retrieved_at=body["retrieved_at"], previous=previous)
                if encoded(intel.compact(view)) != encoded(body):
                    corrupt()
                previous = body
                verified.add(pin)
        for series in index.reviews.values():
            for _, decision in series:
                pin = decision.finding
                if pin and pin not in verified:
                    raw = read_origin(pin)
                    if type(raw) is not bytes or len(raw) > intel.MAX_BYTES or sha256(raw).hexdigest() != pin.sha256:
                        corrupt()
                    verified.add(pin)
        return
    except (ValueError, KeyError, TypeError, RecursionError, OverflowError):
        pass
    corrupt()


def _rows(log, *, full):
    columns = "*" if full else "id,digest"
    return log.conn.execute(text(f"""SELECT {columns} FROM defense_entries
        WHERE case_id=:case AND owner_id=:owner
        AND kind IN ('intel_kev','intel_inventory','intel_review')
        LIMIT 513 FOR SHARE"""), {"case": log.case_id, "owner": log.owner}).mappings().all()


def _stamp(rows):
    return frozenset((row["id"], row["digest"]) for row in rows)


class _Capture:
    def __init__(self, session, action=None, key=None, request=None):
        self.session = session
        self.write = action is not None
        self.operation = (action, key, request.model_dump(mode="json")) if self.write else None
        self.old = None
        with session.transaction(write=self.write) as log:
            if self.write:
                _, self.old = log.operation(*self.operation)
                if self.old and self.old["state"] != "committed":
                    stale()
                if not self.old and request.expected_case_revision != log.case_revision:
                    stale()
            self.revision = log.case_revision
            self.owner = log.owner
            rows = _rows(log, full=True)
        self.stamp = _stamp(rows)
        self.history = _checked([(row, store.decode(row)) for row in rows])
        self.pins = ()
        self.now = datetime.now(timezone.utc)

    def appended(self, log, entry_id):
        entry = log.read(entry_id)
        # Ordering is part of replay. Never commit an entry whose clock
        # regressed behind an already saved decision or source.
        if any(row["created_at"] > entry[0]["created_at"] for row, _ in self.history.entries.values()):
            stale()
        return entry

    def _guard(self, log):
        if (log.owner != self.owner or log.case_id != self.session.case_id or self.revision != log.case_revision or
                self.stamp != _stamp(_rows(log, full=False))):
            stale()

    def originals(self, *pins):
        self.pins = tuple(dict.fromkeys(pin for pin in pins if pin is not None))
        if not self.pins:
            return {}
        with self.session.transaction(write=self.write) as log:
            self._guard(log)
            return {pin: log.origin(pin, limit=intel.MAX_BYTES) for pin in self.pins}

    @contextmanager
    def finish(self):
        with self.session.transaction(write=self.write) as log:
            self._guard(log)
            for pin in self.pins:
                log.origin(pin, limit=intel.MAX_BYTES)
            args = None
            if self.write:
                args, old = log.operation(*self.operation)
                if old != self.old:
                    stale()
            yield log, args


def _info(entry, now):
    if not entry:
        return None
    row, body = entry
    instant, nanos = instant_utc(body["source_at"])
    elapsed = now - instant
    age = elapsed.days - int(elapsed.seconds == 0 and elapsed.microseconds * 1000 < nanos)
    return wire.SnapshotInfo(
        id=row["id"], revision=row["revision"], origin=_origin(body), age_days=max(0, age),
        total=sum(not head[1] for head in body["heads"].values()),
        **{k: body[k] for k in ("kind", "title", "publisher", "digest", "source_version",
                                "source_at", "retrieved_at")},
        **{k: len(v) for k, v in body["changes"].items()})


def import_snapshot(session: Session, key: str, request: wire.ImportSnapshot) -> wire.SnapshotResult:
    kind = request.kind
    capture = _Capture(session, "intel_import", key, request)
    prev = capture.history.latest(kind)
    if capture.old:
        entry = capture.history.entries.get(capture.old["entry_id"])
        if not entry or entry[0]["kind"] != "intel_" + kind:
            corrupt()
        duplicate = request.previous_id == _id(entry)
        if (bytes(capture.old["scope"]) != encoded({"duplicate": duplicate}) or
                request.origin.sha256 != entry[1]["origin"]["sha256"] or
                not duplicate and (request.previous_id != entry[0]["parent_id"] or
                                   _origin(entry[1]) != request.origin)):
            corrupt()
        raw = capture.originals(request.origin, _origin(entry[1]))
        intel.replay(raw[request.origin], receipt=entry[1])
        with capture.finish():
            return wire.SnapshotResult(case_id=session.case_id, snapshot=_info(entry, capture.now),
                                       duplicate=duplicate)
    if request.previous_id != _id(prev):
        stale()
    previous = prev[1] if prev else None
    raw = capture.originals(request.origin, _origin(previous) if previous else None)
    if previous and request.origin.sha256 != previous["origin"]["sha256"]:
        intel.replay(raw[_origin(previous)], receipt=previous)
    view = intel.snapshot(raw[request.origin], kind=kind, origin=request.origin.model_dump(mode="json"),
                          retrieved_at=store.timestamp(capture.now), previous=previous)
    cursor = intel.compact(view)
    duplicate = previous is not None and previous["digest"] == cursor["digest"]
    with capture.finish() as (log, args):
        if duplicate:
            entry = prev
        else:
            new_id = log.append("intel_" + kind, _TITLES[kind], cursor, previous=prev[0] if prev else None)
            entry = capture.appended(log, new_id)
        log.finish(args, _id(entry), {"duplicate": duplicate})
        return wire.SnapshotResult(case_id=session.case_id, snapshot=_info(entry, capture.now), duplicate=duplicate)


def item_passages(original: bytes, ids) -> dict[str, wire.ItemPassage]:
    """Locate members only AFTER intel.replay has validated shape and uniqueness.

    Decode JSON keys and values, never search raw text for a matching substring.
    Track UTF-8 positions incrementally, including a possible initial BOM. For
    large records cite just the actual cveID string, including its quotes.
    """
    doc = original.decode("utf-8-sig")
    decode = json.JSONDecoder().raw_decode
    whitespace = re.compile(r"[ \r\n\t]*")

    def skip(i):
        return whitespace.match(doc, i).end()

    def member(i, name):
        pos = skip(i + 1)
        while doc[pos] != "}":
            key, end = decode(doc, pos)
            pos = skip(skip(end) + 1)
            if key == name:
                return pos
            _, end = decode(doc, pos)
            pos = skip(end)
            if doc[pos] == ",":
                pos = skip(pos + 1)
        corrupt()

    pos = skip(member(skip(0), "vulnerabilities") + 1)
    previous, offset = 0, 3 if original.startswith(b"\xef\xbb\xbf") else 0
    result = {}
    while doc[pos] != "]":
        item, end = decode(doc, pos)
        key = item["cveID"]
        if key in ids:
            left, right, kind = pos, end, "record"
            if end - pos > 65536 or len(doc[pos:end].encode()) > 65536:
                left = member(pos, "cveID")
                _, right = decode(doc, left)
                kind = "identifier"
            start = offset + len(doc[previous:left].encode())
            offset = start + len(doc[left:right].encode())
            previous = right
            result[key] = wire.ItemPassage(start=start, end=offset, kind=kind,
                                           digest=sha256(original[start:offset]).hexdigest())
            if len(result) == len(ids):
                break
        pos = skip(end)
        if doc[pos] == ",":
            pos = skip(pos + 1)
    return result


def _load(capture, snapshot, inventory, finding=None):
    kev = _origin(snapshot[1]) if snapshot else None
    assets = _origin(inventory[1]) if inventory else None
    originals = capture.originals(kev, assets, finding)
    return (intel.replay(originals[kev], receipt=snapshot[1]) if kev else None,
            intel.replay(originals[assets], receipt=inventory[1]) if assets else None,
            originals.get(kev))


def review(session: Session, key: str, request: wire.Review) -> wire.ReviewResult:
    _validate_text(request)
    capture = _Capture(session, "intel_review", key, request)
    history = capture.history
    series = history.reviews[request.id]
    prev = series[-1] if series else None
    if capture.old:
        saved = next((decision for row, decision in series if row["id"] == capture.old["entry_id"]), None)
        if (not saved or bytes(capture.old["scope"]) != encoded({}) or
                saved.model_dump(include=set(wire.Review.model_fields)) != request.model_dump()):
            corrupt()
        snapshot = history.entries[saved.snapshot_id]
        inventory = history.entries.get(saved.inventory_id)
    else:
        snapshot = history.latest("kev")
        inventory = history.latest("inventory")
        if (request.snapshot_id != _id(snapshot) or request.inventory_id != _id(inventory) or
                request.previous_id != _id(prev)):
            stale()

    # Replay exactly the selected snapshot(s) before relying on their heads.
    # Finding bytes are only a user-selected reference and are never parsed.
    _load(capture, snapshot, inventory, request.finding)
    head = snapshot[1]["heads"].get(request.id)
    asset_digest = _asset(inventory, request.asset_id)
    if (not head or head[1] or request.item_digest != head[2] or request.asset_id and not asset_digest):
        stale()
    with capture.finish() as (log, args):
        if not capture.old:
            value = wire.SavedReview(**request.model_dump(), asset_digest=asset_digest)
            review_id = log.append("intel_review", "Review " + request.id, value.model_dump(mode="json"),
                                   previous=prev[0] if prev else None)
            log.finish(args, review_id, {})
            saved = _decision(capture.appended(log, review_id)[0], value)
        return wire.ReviewResult(case_id=session.case_id, decision=saved)


def _summary(item, series, inventory):
    last = series[-1][1] if series else None
    linked = last and last.asset_id is not None
    changed = linked and _asset(inventory, last.asset_id) != last.asset_digest
    state = (intel.review_state(item, last.item_digest, last.state) if last and not changed
             else intel.review_state(item))
    return wire.AdvisorySummary(
        id=item["id"], revision=item["revision"], digest=item["digest"], withdrawn=item["withdrawn"],
        title=item.get("title", item["id"]), vendor=item.get("vendor", ""), product=item.get("product", ""),
        date_added=item.get("date_added"), date_disputed=item.get("date_disputed", False),
        state=state, priority=last.priority if state not in ("withdrawn", "new") else None,
        decision_id=last.decision_id if last else None)


def _order(summary):
    day = date.fromisoformat(summary.date_added).toordinal() if summary.date_added else 0
    return summary.withdrawn, _PRIORITY[summary.priority], -day, summary.id


def listing(session: Session, request: wire.Listing) -> wire.Inbox:
    capture = _Capture(session)
    history = capture.history
    snapshot = history.latest("kev")
    inventory = history.latest("inventory")
    view, _, _ = _load(capture, snapshot, inventory)
    query = request.search.strip().casefold()
    results = []
    for item in view["items"] if view else ():
        if query and not any(query in item.get(field, "").casefold()
                             for field in ("id", "title", "vendor", "product")):
            continue
        if request.recent_days is not None:
            if item["withdrawn"] or item["date_disputed"]:
                continue
            age = (capture.now.date() - date.fromisoformat(item["date_added"])).days
            if not 0 <= age < request.recent_days:
                continue
        results.append(_summary(item, history.reviews.get(item["id"], []), inventory))
    results.sort(key=_order)
    result = wire.Inbox(case_id=session.case_id, kev=_info(snapshot, capture.now),
                        inventory=_info(inventory, capture.now), total=len(results),
                        items=results[request.offset:request.offset + request.limit])
    with capture.finish():
        return result


def read(session: Session, request: wire.OpenItem) -> wire.AdvisoryDetail:
    capture = _Capture(session)
    history = capture.history
    latest = history.latest("kev")
    snapshot = history.entries.get(request.snapshot_id) if request.snapshot_id is not None else latest
    if not snapshot or snapshot[0]["kind"] != "intel_kev" or request.id not in snapshot[1]["heads"]:
        unavailable()
    current = _id(snapshot) == _id(latest)
    # Never present current inventory hints as historical evidence.
    inventory = history.latest("inventory") if current else None
    view, assets, raw = _load(capture, snapshot, inventory)
    item = next(item for item in view["items"] if item["id"] == request.id)
    series = history.reviews[request.id]
    linked_inventory = inventory
    if not current:
        series = [pair for pair in series if pair[1].snapshot_id == _id(snapshot)]
        if series:
            linked_inventory = history.entries.get(series[-1][1].inventory_id)
    result = wire.AdvisoryDetail(
        case_id=session.case_id, current=current, snapshot=_info(snapshot, capture.now),
        inventory=_info(inventory, capture.now), item=_summary(item, series, linked_inventory),
        passage=None if item["withdrawn"] else item_passages(raw, {request.id})[request.id],
        excerpt=item.get("excerpt", ""), required_action=item.get("required_action", ""),
        due_date=item.get("due_date"), ransomware=item.get("ransomware"), notes=item.get("notes", ""),
        references=item.get("references", []), cwes=item.get("cwes", []),
        hints=intel.hints(item, assets, as_of=store.timestamp(capture.now)),
        decisions=[decision for _, decision in series],
        versions=[_info(entry, capture.now) for entry in reversed(history.feeds["kev"])
                  if request.id in entry[1]["heads"]])
    with capture.finish():
        return result
