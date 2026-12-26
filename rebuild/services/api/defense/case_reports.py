"""Owner-scoped defense history for review, never a recovery archive.

Call build inside the authorized Log transaction, then render that same report
after session reauthorization. Only immutable history is selected. Original
citations are checked against current grants. No connectors or rule runs.
"""
from collections import defaultdict
from hashlib import sha256
import re
from uuid import UUID

from sqlalchemy import text

from services.api.errors import Problem
from . import comparisons, inbox, intel, library, reports, scenarios, store
from .contracts import Metrics, Origin
from .engine_inputs import MAX_BYTES, digest, encoded, instant_utc

SCHEMA = "omniforge.defense-case-report.v1"
MAX_OUTPUT = 1 << 20
_MAX_ORIGINALS = 64 << 20
_LIMITS = (
    "Review of saved case records only. No live checks or independent attestation.",
    "Source completeness, blind evaluation, actual alerts and native equivalence are unverified.",
    "Counts use supplied event labels. Null rates are unmeasured. Paired results exclude unresolved rows.",
    "Missing fields, late events and benign alternatives can change the preferred rule.",
    "Scenario judgments and advisory decisions are owner assessments. Asset applicability is unknown.",
    "Advisory counts use saved snapshot metadata. Catalog and inventory contents were not reinterpreted.",
    "Original byte ranges include the start and exclude the end. Keep the private originals to reopen them.",
)
_REDACTIONS = (
    "Original content, event and asset names, rule literals, field names and source settings are omitted.",
    "Operations, sessions, connections and entries without a supported report section are excluded.",
)
_LINK = re.compile(r"(?i)://|[/\\]{2}|(?:mailto|data|javascript|file):|\w[.]\w|[\w.]@[\w.]|<|>")


def _overflow():
    raise Problem(413, "report_too_large", "validation", "This case exceeds the report limits.")


def _prose(value, private):
    if value is None:
        return None
    if not private:
        return "[redacted]"
    # No interpolation into Markdown syntax. Reapply the case's portable
    # metadata gate, including for older comparison decision reasons.
    value = reports.literal(store.message(value, "review")).strip()
    if _LINK.search(value):
        return "[link or markup redacted]"
    return "'" + value if value.startswith(("=", "+", "-", "@")) else value


def _dump(model):
    return model.model_dump(mode="json") if model is not None else None


class _Snapshot:
    """One scoped read. Reuse checked series and originals only in this request."""

    def __init__(self, log):
        self.log, self.owner, self.case_id = log, log.owner, log.case_id
        self.conn = log.conn  # Library validation checks this case's source exposure.
        self._origins = {}
        self._remaining = _MAX_ORIGINALS
        self.groups = defaultdict(list)
        rows = log.conn.execute(text("""SELECT * FROM defense_entries
            WHERE case_id=:case AND owner_id=:owner
            ORDER BY series_id,revision LIMIT 513 FOR SHARE"""),
            {"case": self.case_id, "owner": self.owner}).mappings()
        seen, size = set(), 0
        for row in rows:
            size += len(row["body"])
            if len(seen) >= store.MAX_ENTRIES or size > store.CASE_BYTES:
                _overflow()
            if (row["case_id"] != self.case_id or row["owner_id"] != self.owner
                    or type(row["id"]) is not UUID or row["id"] in seen):
                store.corrupt()
            seen.add(row["id"])
            self.groups[row["series_id"]].append((row, store.decode(row)))
        for key, entries in self.groups.items():
            entries.sort(key=lambda pair: pair[0]["revision"])
            if len(entries) > 256 or entries[0][0]["id"] != key:
                store.corrupt()
            for i, (row, _) in enumerate(entries):
                if row["revision"] != i + 1 or i and row["parent_id"] != entries[i - 1][0]["id"]:
                    store.corrupt()

    def series(self, key):
        if key not in self.groups:
            store.corrupt()
        return self.groups[key]

    def origin(self, pin, *, limit=MAX_BYTES):
        if pin not in self._origins:
            raw = self.log.origin(pin, limit=limit)
            self._remaining -= len(raw)
            if self._remaining < 0:
                _overflow()
            if sha256(raw).hexdigest() != pin.sha256:
                store.corrupt()
            self._origins[pin] = raw
        raw = self._origins[pin]
        if len(raw) > limit:
            store.corrupt()
        return raw


def _entry(row):
    return {"entry_id": str(row["id"]), "revision": row["revision"], "entry_sha256": row["digest"],
            "created_at": store.timestamp(row["created_at"])}


def _window(options):
    return {"format": options.format, "start": options.start, "end": options.end}


def _range(item):
    return {"start": item.start, "end": item.end, "sha256": item.sha256}


def _rule_diff(left, right):
    # Assign local field ordinals across the pair. Parallel branch and
    # condition positions describe edits, not semantic equivalence.
    fields = {}
    def shape(rule):
        return [[{"field_number": fields.setdefault(c.field, len(fields) + 1),
                  "op": c.op, "case_sensitive": c.case_sensitive} for c in branch.all]
                for branch in rule.any]
    return {"baseline": shape(left), "candidate": shape(right),
            "changed_literal_positions": [[i, j]
                for i, (a, b) in enumerate(zip(left.any, right.any), 1)
                for j, (c, d) in enumerate(zip(a.all, b.all), 1) if c.value != d.value]}


def _scores(metrics):
    # Never emit arbitrary keys from a stored metrics dictionary.
    return metrics.model_dump(exclude={"denominators"})


def _comparison(snapshot, key, private):
    value = comparisons.detail(snapshot, key)
    history = snapshot.series(key)
    result = value.result
    citations = []
    for item in result.rows:
        occurred = item.times.get("occurred_at", {}).get("utc")
        if occurred is not None:
            instant_utc(occurred)
        citations.append({**_range(item), "label": item.label, "occurred_at": occurred,
                          "baseline": item.baseline, "candidate": item.candidate, "paired": item.paired,
                          "changed": item.changed, "baseline_missing": len(item.baseline_missing),
                          "candidate_missing": len(item.candidate_missing)})
    exclusions = [{**_range(item), "reason": item.reason} for item in result.excluded]
    tuning = {"status": "absent"}
    if value.tuning_sha256:
        tuning = {"status": "separate", **{k: _scores(Metrics.model_validate(result.tuning[k]))
                                           for k in ("baseline", "candidate")}}
    audit = {}
    if value.audit_trail is not None:
        trail = value.audit_trail
        # Only association pins and half-open coordinates. The sealed linkage
        # contains neither event data nor the private source configuration.
        audit["audit_trace"] = {"window_id": str(trail.window_id), "source": _dump(trail.source),
                                "binding_sha256": trail.binding_sha256,
                                "evidence_sha256": trail.evidence_sha256,
                                "ranges": [{"projected": _range(link.projected), "source": _range(link.source)}
                                           for link in trail.links]}
    decisions = [{**_entry(row), "decision": choice.decision, "reason": _prose(choice.reason, private)}
                 for (row, _), choice in zip(history[1:], value.decisions, strict=True)]
    quality = ("total", "accepted", "duplicates", "missing_time", "out_of_window", "without_timestamp",
               "unlabelled", "disputed", "clock_disagreement", "late", "rejected", "conflicting")
    return {**_entry(history[0][0]), "latest_revision": value.revision, "rerun_of": store.identifier(value.rerun_of),
            "digest": value.digest, "restored": value.restored, "prior_exposure": value.prior_exposure,
            "origins": [_dump(o) for o in value.origins()], "window": _window(value.options),
            "library": _dump(value.library), "rule_diff": _rule_diff(value.baseline, value.candidate),
            "evaluation_sha256": digest([result.engine, result.backend]),
            **result.model_dump(include={"dataset_sha256", "mapping_sha256", "split_sha256",
                                         "label_revision_sha256", "baseline_rule_sha256", "candidate_rule_sha256",
                                         "result_sha256", "total", "paired", "comparable", "same_eligibility"}),
            "quality": {k: result.quality[k] for k in quality},
            "baseline": _scores(result.baseline), "candidate": _scores(result.candidate),
            "paired_baseline": _scores(result.intersection.baseline),
            "paired_candidate": _scores(result.intersection.candidate),
            "trade_off": {k: getattr(result.candidate, k) - getattr(result.baseline, k)
                          for k in ("fp", "fn")} if result.comparable else None,
            "tuning": tuning, "citations": citations, "excluded": exclusions, "decisions": decisions, **audit}


def _version(snapshot, row, private):
    item = library.validate_snapshot(snapshot, row["series_id"], row["revision"])
    spec, saved = item.spec, item.snapshot
    data = {**_entry(row), "series_id": str(item.id), "kind": spec.kind, "digest": item.digest,
            "parent": _dump(item.parent), "restored_from": _dump(item.restored_from),
            "historical": item.historical, "prior_exposure": item.prior_exposure,
            "evaluation_reviewed": item.evaluation_reviewed, "blind_status": item.blind_status,
            "stale_profile": item.stale_profile, "reason": _prose(item.reason, private)}
    if spec.kind == "profile":
        data.update(origin=_dump(spec.origin), window=_window(spec.options))
    else:
        data["profile"] = _dump(spec.profile)
    if spec.kind == "dataset":
        refs = {m.event_id: m for m in saved.members if m.split == "evaluation" and not m.exclusion}
        data.update(saved.model_dump(exclude={"members"}), tuning_origin=_dump(spec.tuning),
                    corrections=[{**_range(refs[c.event_id]), "origin": c.origin, "label": c.label,
                                  "reason": _prose(c.reason, private)} for c in spec.corrections])
    elif spec.kind == "rule":
        data.update(saved.model_dump(exclude={"evaluator", "backend"}))
    else:
        data.update(saved.model_dump(exclude={"quality", "receipt"}),
                    **saved.receipt.model_dump(exclude={"schema_version"}))
    return data


def _scenario(snapshot, key, private):
    entries = snapshot.series(key)
    value = scenarios.validate_history(snapshot, entries)
    definitions, reviews, order = [], [], {}
    for version in value.history:
        spec = version.definition
        numbers = order[version.revision] = {s.id: i for i, s in enumerate(spec.stages, 1)}
        stages = [{"number": numbers[s.id], "question": _prose(s.question, private),
                   "alternative": _prose(s.alternative, private),
                   "depends_on": [numbers[k] for k in s.depends_on]} for s in spec.stages]
        if version.revision == value.definition_revision:
            for row, state in zip(stages, value.stages, strict=True):
                row.update(state=state.state, blocked_by=[numbers[k] for k in state.blocked_by],
                           review_revision=state.review_revision)
        definitions.append({**_entry(entries[version.revision - 1][0]),
                            "question": _prose(spec.question, private), "basis": spec.basis,
                            "basis_citation": _dump(spec.basis_citation), "basis_sha256": version.basis_sha256,
                            "advisory": _dump(spec.advisory),
                            "comparison_id": store.identifier(spec.comparison_id),
                            "comparison_revision": spec.comparison_revision,
                            "comparison_digest": version.comparison_digest, "historical": version.historical,
                            "reason": _prose(version.reason, private), "stages": stages})
    times = {(t.review_revision, t.evidence_index): t for t in value.timeline}
    for review in value.reviews:
        evidence = []
        for i, ref in enumerate(review.evidence):
            event = times[review.revision, i]
            evidence.append({**ref.model_dump(mode="json", exclude={"note", "occurred_at"}),
                             "range_sha256": review.evidence_sha256[i], "occurred_at": event.occurred_at_utc,
                             "time_conflict": event.time_conflict})
        reviews.append({**_entry(entries[review.revision - 1][0]),
                        "definition_revision": review.definition_revision, "historical": review.historical,
                        "stage": order[review.definition_revision][review.stage_id],
                        "conclusion": review.conclusion, "detection": review.detection,
                        "prevention": review.prevention, "reason": _prose(review.reason, private),
                        "gaps": [_prose(g, private) for g in review.gaps],
                        "follow_up": _prose(review.follow_up, private), "citations": evidence,
                        "correlations": [_dump(c) for c in review.correlations]})
    return {"id": str(key), "revision": value.revision, "digest": value.digest, "stale": value.stale,
            "failure_count": value.failure_count, "definitions": definitions, "reviews": reviews}


def _advisories(snapshot, entries, private):
    # Recheck compact cursor seals and the owner decision chain. Do not
    # reparse an entire catalog or calculate new hints in the transaction.
    history = inbox._checked(entries)
    feeds, decisions = [], []
    for kind, series in history.feeds.items():
        for row, cursor in series:
            origin = Origin.model_validate_json(encoded(cursor["origin"]))
            snapshot.origin(origin, limit=intel.MAX_BYTES)
            feeds.append({**_entry(row), "kind": kind, "origin": _dump(origin), "digest": cursor["digest"],
                          "source_version": cursor["source_version"], "source_at": cursor["source_at"],
                          "retrieved_at": cursor["retrieved_at"],
                          "active": sum(not h[1] for h in cursor["heads"].values()),
                          "withdrawn": sum(h[1] for h in cursor["heads"].values()),
                          "changes": {k: len(v) for k, v in cursor["changes"].items()}})
    for cve, series in sorted(history.reviews.items()):
        for row, item in series:
            if item.finding:
                snapshot.origin(item.finding, limit=intel.MAX_BYTES)
            decisions.append({**_entry(row), "cve": cve, "snapshot_id": str(item.snapshot_id),
                              "item_digest": item.item_digest, "inventory_id": store.identifier(item.inventory_id),
                              "asset_digest": item.asset_digest, "finding": _dump(item.finding),
                              "case_link": item.link_case, "state": item.state, "priority": item.priority,
                              "reason": _prose(item.reason, private), "applicability": "unknown",
                              "latest_review": item.decision_id == series[-1][1].decision_id,
                              "latest_snapshots": item.snapshot_id == history.latest("kev")[0]["id"]
                              and item.inventory_id == inbox._id(history.latest("inventory"))})
    return feeds, decisions


def _build(log, private):
    snapshot = _Snapshot(log)
    report = {"schema": SCHEMA, "case_id": str(snapshot.case_id), "case_revision": log.case_revision,
              "sensitivity": "private_owner_text" if private else "redacted",
              "limitations": list(_LIMITS), "redactions": [*_REDACTIONS,
                  "Private review. Owner descriptions may contain sensitive details." if private else
                  "Owner prose is redacted. Open the case for questions, alternatives and reasons."],
              "attestation": "owner_records_only", "comparisons": [], "library": [], "scenarios": [],
              "omitted_entries": 0}
    feeds = []
    remaining = MAX_OUTPUT

    def append(section, record):
        nonlocal remaining
        remaining -= len(encoded(record))
        if remaining < 0:
            _overflow()
        report[section].append(record)

    for key, entries in sorted(snapshot.groups.items()):
        root = entries[0][0]["kind"]
        if root == "comparison":
            append("comparisons", _comparison(snapshot, key, private))
        elif root == "scenario":
            append("scenarios", _scenario(snapshot, key, private))
        elif root in ("library_profile", "library_dataset", "library_filter", "library_rule"):
            for row, _ in entries:
                append("library", _version(snapshot, row, private))
        elif root in inbox.KINDS:
            feeds.extend(entries)
        else:
            # No export of free-form names, IDs, or payloads from future kinds.
            report["omitted_entries"] += len(entries)
    report["snapshots"], report["advisory_reviews"] = _advisories(snapshot, feeds, private)
    report["report_sha256"] = digest(report)
    if len(encoded(report)) + 1 > MAX_OUTPUT:
        _overflow()
    return report


def build(log, *, include_owner_text=False):
    """Return detached, deterministic metadata within this authorized transaction."""
    if type(include_owner_text) is not bool:
        raise Problem(422, "invalid_report_scope", "validation", "Choose an explicit report scope.")
    try:
        return _build(log, include_owner_text)
    except (ValueError, KeyError, IndexError, TypeError, RecursionError, OverflowError):
        pass
    store.corrupt()

def _source(pin):
    return f"Association {pin['association_id']} revision {pin['association_revision']} SHA-256 {pin['sha256']}"


def _window_text(window):
    if window["start"]:
        return f"{window['format']} from {window['start']} through {window['end']} inclusive"
    return f"{window['format']} with no time restriction"


def _markdown(report):
    # Every dynamic line is indented, with blank lines separating code blocks
    # from static headings. No inline HTML, links, images or dynamic headings.
    out = ["# Case defense review", ""]

    def line(value):
        out.append(reports.literal(value))

    def section(name, key):
        out.extend(["", "## " + name, ""])
        if not report[key]:
            out.append("No saved records.")

    def cite(c):
        return f"bytes [{c['start']}, {c['end']}) SHA-256 {c.get('range_sha256', c['sha256'])}"

    def record(r):
        line(f"Record {r['entry_id']} revision {r['revision']} saved {r['created_at']}")

    line(f"Case {report['case_id']} revision {report['case_revision']}")
    line("Sensitivity " + report["sensitivity"].replace("_", " "))
    line("Report SHA-256 " + report["report_sha256"])
    line(f"Unsupported entries omitted {report['omitted_entries']}")
    out.extend(["", "## Redactions and limitations", ""])
    out.extend("- " + s for s in report["redactions"] + report["limitations"])

    section("Rule comparisons", "comparisons")
    for item in report["comparisons"]:
        record(item)
        line("Replay digest " + item["digest"])
        line(_window_text(item["window"]))
        for role, pin in zip(("Evaluation", "Tuning"), item["origins"]):
            line(role + " " + _source(pin))
        if "audit_trace" in item:
            trace = item["audit_trace"]
            line("Supplied audit export " + _source(trace["source"]))
            line(f"Window {trace['window_id']} binding SHA-256 {trace['binding_sha256']}")
            line("Source evidence SHA-256 " + trace["evidence_sha256"])
            for link in trace["ranges"]:
                line(f"Projected {cite(link['projected'])} from supplied {cite(link['source'])}")
        line(f"Tuning {item['tuning']['status']}. Prior exposure {item['prior_exposure']}.")
        for field in ("mapping", "dataset", "split", "label_revision", "baseline_rule", "candidate_rule"):
            line(f"{field.replace('_', ' ').capitalize()} SHA-256 {item[field + '_sha256']}")
        line("Field numbers are local to this pair. Rule names, field names and values are redacted.")
        for side in ("baseline", "candidate"):
            for i, branch in enumerate(item["rule_diff"][side], 1):
                line(f"{side.capitalize()} alternative {i} " + " AND ".join(
                    f"field {c['field_number']} {c['op']} ({'exact' if c['case_sensitive'] else 'ignore'} case)"
                    for c in branch))
        line(f"Changed literal positions (alternative, condition) {item['rule_diff']['changed_literal_positions']}")
        line(f"Paired {item['paired']} of {item['total']}. Excluded {len(item['excluded'])}.")
        line("Quality " + ", ".join(f"{k} {v}" for k, v in sorted(item["quality"].items())))
        for name in ("baseline", "candidate", "paired_baseline", "paired_candidate"):
            m = item[name]
            line(f"{name.replace('_', ' ').capitalize()} scored {m['scored']}/{m['total']}, "
                 f"TP {m['tp']} FP {m['fp']} TN {m['tn']} FN {m['fn']}, "
                 f"unknown attack {m['unknown_attack']}, unknown benign {m['unknown_benign']}, "
                 f"unlabelled {m['unlabelled']}, precision {reports.rate(m['precision'])}, "
                 f"recall {reports.rate(m['recall'])}, false positive rate {reports.rate(m['false_positive_rate'])}")
        delta = item["trade_off"]
        line(f"Candidate minus baseline false alarms {delta['fp']:+}, misses {delta['fn']:+}."
             if delta else "Incomparable scoring sets. No preference can be inferred.")
        for d in item["decisions"]:
            line(f"Owner revision {d['revision']} at {d['created_at']} {d['decision']} — {d['reason']}")
        if not item["decisions"]:
            line("No owner preference recorded.")
        for c in item["citations"]:
            line(f"{cite(c)} {c['occurred_at'] or 'time unknown'} {c['label']} {c['baseline']} to {c['candidate']}")
        for c in item["excluded"]:
            line(f"Excluded {cite(c)} {c['reason']}")
        out.append("")

    section("Library revisions", "library")
    for item in report["library"]:
        record(item)
        line(f"{item['kind']} {item['series_id']} digest {item['digest']}")
        line(f"Historical {item['historical']}. Stale profile {item['stale_profile']}. "
             f"Evaluation source reviewed {item['evaluation_reviewed']}. Reason {item['reason']}")
        if item["kind"] == "profile":
            line(_source(item["origin"]) + " " + _window_text(item["window"]))
        else:
            p = item["profile"]
            line(f"Profile {p['id']} revision {p['revision']}")
        if item["kind"] == "dataset":
            line(f"Evaluation {item['evaluation']}, tuning {item['tuning']}, excluded {item['excluded']}")
            line("Labels SHA-256 " + item["label_revision_sha256"])
            for c in item["corrections"]:
                line(f"Correction {cite(c)} {c['label']} from {c['origin']} — {c['reason']}")
        elif item["kind"] == "rule":
            line(f"Normalized rule {item['normalized_sha256']} — {item['approval']}")
        else:
            line(f"{item['status']} filtered {item['filtered']}/{item['total']}, returned {item['returned']}")
        out.append("")

    section("Investigations", "scenarios")
    for item in report["scenarios"]:
        line(f"Scenario {item['id']} revision {item['revision']}. Stale {item['stale']}. Failures {item['failure_count']}.")
        for d in item["definitions"]:
            record(d)
            line(f"Basis {d['basis']}. Historical {d['historical']}. Question {d['question']}")
            if d["basis_citation"]:
                c = d["basis_citation"]
                line(f"{_source(c)} bytes [{c['start']}, {c['end']}) SHA-256 {d['basis_sha256']}")
            basis = d.get("advisory")
            if basis:
                line(f"Reviewed advisory {basis['id']} item revision {basis['item_revision']} {basis['item_digest']}")
                line(f"Catalog {basis['snapshot_id']} revision {basis['snapshot_revision']} {basis['snapshot_digest']}")
                line(f"Decision {basis['decision_id']} revision {basis['decision_revision']} {basis['decision_sha256']}")
                line(f"Cited {basis['passage_kind']} SHA-256 {basis['passage_sha256']}")
            elif d["basis"] == "advisory":
                line("Manual advisory citation. No verified review is attached.")
            if d["comparison_id"]:
                line(f"Comparison {d['comparison_id']} revision {d['comparison_revision']} {d['comparison_digest']}")
            for s in d["stages"]:
                line(f"Stage {s['number']} {s.get('state', 'historical')}. Depends on {s['depends_on']}. {s['question']}")
                line("Alternative explanation " + s["alternative"])
        for r in item["reviews"]:
            record(r)
            line(f"Definition {r['definition_revision']} stage {r['stage']}. Historical {r['historical']}. "
                 f"Owner assessment {r['conclusion']}, detection {r['detection']}, prevention {r['prevention']}.")
            line("Reason " + r["reason"])
            for gap in r["gaps"]:
                line("Gap " + gap)
            if r["follow_up"]:
                line("Follow-up " + r["follow_up"])
            for c in r["citations"]:
                line(f"{c['role']} {_source(c)} {cite(c)} {c['occurred_at'] or 'time unknown'}"
                     + (" (time conflict)" if c["time_conflict"] else ""))
        out.append("")

    section("Advisory and inventory snapshots", "snapshots")
    for item in report["snapshots"]:
        record(item)
        line(f"{item['kind']} version {item['source_version']} dated {item['source_at']} saved {item['retrieved_at']}")
        line(f"Active {item['active']}, withdrawn {item['withdrawn']}. " + _source(item["origin"]))
    section("Owner advisory reviews", "advisory_reviews")
    for d in report["advisory_reviews"]:
        record(d)
        line(f"{d['cve']} snapshot {d['snapshot_id']} item {d['item_digest']}")
        line(f"Latest review {d['latest_review']}. Latest snapshots {d['latest_snapshots']}. "
             f"{d['priority']} {d['state']}. Applicability unknown. Reason {d['reason']}")
        if d["finding"]:
            line("Finding " + _source(d["finding"]))
    return ("\n".join(out) + "\n").encode("utf-8")


def render(report, format):
    """Only render trusted build output. A digest is a consistency check, never authority."""
    if type(format) is not str or format not in ("markdown", "md", "json"):
        raise Problem(422, "invalid_report_format", "validation", "Choose Markdown or JSON.")
    try:
        if (type(report) is not dict or report.get("schema") != SCHEMA
                or report.get("report_sha256") != digest({k: v for k, v in report.items() if k != "report_sha256"})):
            store.corrupt()
        raw = encoded(report) + b"\n"
        if len(raw) > MAX_OUTPUT:
            _overflow()
        if format != "json":
            raw = _markdown(report)
        if len(raw) > MAX_OUTPUT:
            _overflow()
        return raw
    except (ValueError, KeyError, IndexError, TypeError, RecursionError, OverflowError):
        pass
    store.corrupt()
