"""Closed inert Group 3 package graph. No SQL, connection discovery or dispatch."""
from collections import defaultdict
from datetime import datetime
from hashlib import sha256
from typing import get_args
from uuid import UUID

from services.api import case_package
from . import comparisons, engine, inbox, intel, library, library_evidence, portable_metadata, scenarios, store
from . import structure_budget
from .engine_inputs import MAX_BYTES, digest, encoded
from .lifecycle_models import MAX_EVENTS, NAMES, State


SCHEMA = "omniforge.defense-appendix.v1"
MAX_APPENDIX = 24 << 20
LIBRARY = {"library_profile", "library_rule", "library_dataset", "library_filter"}
SOURCES = {"source_window", "splunk_read", "splunk_check"}
KINDS = LIBRARY | SOURCES | set(inbox.KINDS) | {
    "comparison", "decision", "scenario", "scenario_revision", "scenario_review"}
EXPOSURES = {"compare", "preview", "rerun", "tuning", "range_read", "source_preview",
             "numeric_preview", "rule_suggestion", "library_filter", "library_replay",
             "library_tuning", "library_correction", "check_aggregate", "check_sigma", "source_window"}
RESULT_KINDS = {NAMES["comparison"]: "comparison", NAMES["kev_refresh"]: "intel_kev",
                NAMES["splunk_read"]: "splunk_read", NAMES["splunk_check"]: "splunk_check"}


def require(ok):
    if not ok:
        raise ValueError("Invalid defense appendix")


def identifier(value):
    require(type(value) is str and len(value) == 36)
    key = UUID(value)
    require(key.int and str(key) == value)
    return key


def instant(value):
    require(type(value) is str and len(value) == 32)
    dt = datetime.fromisoformat(value)
    require(dt.tzinfo is not None and store.timestamp(dt) == value)
    return dt


def _fields(obj, names):
    require(type(obj) is dict and obj.keys() == set(names.split()))


def parse_entry(item, case_id, owner):
    _fields(item, "case_id id series_id revision parent_id created_at title kind body digest")
    require(item["case_id"] == str(case_id) and item["kind"] in KINDS and type(item["body"]) is dict
            and type(item["title"]) is str and 1 <= len(item["title"]) <= 256
            and type(item["revision"]) is int and 1 <= item["revision"] <= 256)
    row = dict(item, id=identifier(item["id"]), case_id=case_id, owner_id=owner,
               series_id=identifier(item["series_id"]), restored=True,
               parent_id=identifier(item["parent_id"]) if item["parent_id"] is not None else None,
               created_at=instant(item["created_at"]), body=encoded(item["body"]))
    require(len(row["body"]) <= store.MAX_BODY and store.entry_digest(row, item["body"]) == item["digest"])
    store.message(row["title"], "title")
    return row


def _ordered(items, key):
    order = [item[key] for item in items]
    require(order == sorted(set(order)))


def _summaries(items, rows):
    _ordered(items, "id")
    for item in items:
        _fields(item, "id action observed_state updates entry_id created_at updated_at abandoned")
        identifier(item["id"])
        state, action = item["observed_state"], item["action"]
        require(action in RESULT_KINDS and state in get_args(State)
                and type(item["updates"]) is int and 1 <= item["updates"] <= MAX_EVENTS
                and type(item["abandoned"]) is bool and (not item["abandoned"] or state == "unknown")
                and (state == "committed") == (item["entry_id"] is not None)
                and instant(item["created_at"]) <= instant(item["updated_at"]))
        if action == NAMES["comparison"]:
            require(state not in ("awaiting_confirmation", "unknown"))
        else:
            require(state != "paused")
        if item["entry_id"] is not None:
            row = rows[identifier(item["entry_id"])]
            require(row["kind"] == RESULT_KINDS[action])
            if row["kind"] == "comparison":
                require(row["parent_id"] is not None)
            if row["kind"] in ("splunk_check", "splunk_read"):
                require(store.decode(row)["operation_id"] == item["id"])


def structure(data, case_id, revision):
    """Return normalized rows for a source-independent, closed envelope."""
    _fields(data, "schema case_id case_revision entries exposures operations sha256")
    require(data["schema"] == SCHEMA and identifier(data["case_id"]) == case_id
            and type(data["case_revision"]) is int and data["case_revision"] == revision
            and 1 <= revision <= 2147483646)
    for name, cap in (("entries", store.MAX_ENTRIES), ("exposures", 128), ("operations", store.MAX_OPERATIONS)):
        require(type(data[name]) is list and len(data[name]) <= cap)
    require(len(encoded(data)) <= MAX_APPENDIX
            and data["sha256"] == digest({k: v for k, v in data.items() if k != "sha256"}))
    portable_metadata.validate(data)
    _ordered(data["entries"], "id")
    _ordered(data["exposures"], "sha256")
    for pin in data["exposures"]:
        _fields(pin, "sha256 first_action first_at")
        value = pin["sha256"]
        require(type(value) is str and len(value) == 64 and bytes.fromhex(value).hex() == value
                and pin["first_action"] in EXPOSURES)
        instant(pin["first_at"])
    rows = {row["id"]: row for row in (parse_entry(entry, case_id, UUID(int=0)) for entry in data["entries"])}
    require(sum(len(row["body"]) for row in rows.values()) <= store.CASE_BYTES)
    structure_budget.admit((row["body"] for row in rows.values()),
                           structure_budget.reserve(store.MAX_ENTRIES, store.MAX_OPERATIONS))
    _summaries(data["operations"], rows)
    summaries = {item["id"]: item for item in data["operations"]}
    for item in data["entries"]:
        if item["kind"] in ("splunk_read", "splunk_check"):
            require(summaries[item["body"]["operation_id"]]["entry_id"] == item["id"])
    return rows


def insertion_order(rows):
    """The only SQL dependency edges are parent and series. Refuse cycles."""
    pending, complete = set(rows), set()
    while pending:
        ready = sorted(k for k in pending if (rows[k]["series_id"] == k or rows[k]["series_id"] in complete)
                       and (rows[k]["parent_id"] is None or rows[k]["parent_id"] in complete))
        require(ready)
        for key in ready:
            yield rows[key]
        pending.difference_update(ready)
        complete.update(ready)


class _Graph:
    """Read-only subset of Log backed solely by the admitted package."""

    owner = UUID(int=0)  # Scope sentinel only. No source or target principal on the wire.

    def __init__(self, data, rows, snapshot, blobs):
        self.case_id, self.case_revision = snapshot.case.id, snapshot.case.revision
        self.exposed = {p["sha256"] for p in data["exposures"]}
        require(self.exposed <= blobs.keys())
        self.origins = {item.id: item for item in snapshot.origins}
        self.blobs = blobs
        self.groups = defaultdict(list)
        self.rows = {}
        for row in insertion_order(rows):
            body = store.decode(row)
            entries = self.groups[row["series_id"]]
            require(row["revision"] == len(entries) + 1)
            if entries:
                require(row["parent_id"] == entries[-1][0]["id"])
            else:
                require(row["id"] == row["series_id"] and
                        (row["parent_id"] is None or row["kind"] == "comparison"))
            entries.append((row, body))
            self.rows[row["id"]] = row, body

    def series(self, key):
        require(key in self.groups)
        return self.groups[key]

    def origin(self, pin, *, limit=MAX_BYTES):
        original = self.origins[pin.association_id]
        require(original.case_id == self.case_id and original.publication_status == "committed"
                and original.revision == pin.association_revision and original.sha256 == pin.sha256
                and original.bytes <= limit)
        return self.blobs[pin.sha256]


def _comparison(graph, entries):
    row, body = entries[0]
    saved = comparisons.detail(graph, row["id"])
    require(row["title"] == saved.title and all(pin.sha256 in graph.exposed for pin in saved.origins()))
    # A rerun retains the exact saved selection. A branch with changed
    # criteria is a distinct comparison, not another historical evaluation.
    if row["parent_id"] is not None:
        parent, prior = graph.rows[row["parent_id"]]
        require(parent["kind"] == "comparison" and encoded(body["selection"]) == encoded(prior["selection"]))
    selected = comparisons._selection(body["selection"])
    require(encoded(selected.model_dump(mode="json", exclude_none=True)) == encoded(body["selection"]))
    original, tuning = comparisons._sources(graph, selected)
    labels = library.labels_for(graph, selected, original, tuning, current=False)
    result = engine.compare(original, selected.baseline.model_dump(), selected.candidate.model_dump(),
                            options=selected.options.model_dump(), tuning=tuning, labels=labels)
    require(encoded(result) == encoded(body["result"]))
    for decision, value in entries[1:]:
        _fields(value, "comparison_digest decision reason")
        require(decision["title"] == saved.title and 1 <= len(value["reason"]) <= 2000
                and (value["decision"] != "accept_candidate" or saved.result.comparable))
        store.message(value["reason"], "reason")


def _library(graph, entries):
    for row, _ in entries:
        version = library._version(graph, row["series_id"], row["revision"])
        saved = version.saved
        data, _ = library._resolve(graph, saved.spec, current=False)
        library_evidence.validate_binding(saved, data)
        # Rebuild labels, selected members, filtered counts, split and rule
        # metadata using the exact supplied originals. No SQL or active query.
        rebuilt = library_evidence.prepare(saved.spec, data)
        require(encoded(rebuilt.model_dump(mode="json")) == encoded(saved.snapshot.model_dump(mode="json")))
        if saved.spec.kind == "filter" or saved.prior_exposure or (
                saved.spec.kind == "dataset" and saved.spec.corrections):
            require(data.profile.origin.sha256 in graph.exposed)
        if data.tuning is not None:
            require(saved.spec.tuning.sha256 in graph.exposed)


def _source(graph, entries):
    require(len(entries) == 1)
    row, body = entries[0]
    if row["kind"] == "source_window":
        from . import source_windows as source
    else:
        from . import connected as source
    record = source.validate_entry(row, body, lambda pin: graph.origin(pin, limit=intel.MAX_BYTES))
    if row["kind"] == "source_window":
        # Saving a window exposes its original and any derived audit JSONL.
        # A previous read may already have set a different first_action.
        require(record.evidence.selection.origin.sha256 in graph.exposed)
        if record.projection is not None:
            require(record.projection.sha256 in graph.exposed)


def graph_check(data, rows, snapshot, blobs):
    require(type(snapshot) is case_package.Snapshot and type(blobs) is dict
            and all(type(k) is str and type(v) is bytes for k, v in blobs.items()))
    case_package.Package(snapshot, snapshot.manifest(), blobs).verify()
    graph = _Graph(data, rows, snapshot, blobs)
    feeds = []
    for entries in graph.groups.values():
        kind = entries[0][0]["kind"]
        if kind == "comparison":
            _comparison(graph, entries)
        elif kind in LIBRARY:
            _library(graph, entries)
        elif kind == "scenario":
            scenarios.validate_history(graph, entries)
        elif kind in inbox.KINDS:
            feeds.extend(entries)
        elif kind in SOURCES:
            _source(graph, entries)
        else:
            # A decision/review can never be a standalone root.
            require(False)
    inbox.validate_history(feeds, lambda pin: graph.origin(pin, limit=intel.MAX_BYTES))
