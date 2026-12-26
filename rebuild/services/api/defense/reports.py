"""Review-only Markdown. Keep user and source strings inside indented text."""
import unicodedata


def literal(value):
    # A single indented line, including for embedded Markdown, HTML and links.
    flat = "".join(" " if unicodedata.category(ch).startswith("C") or ch in "\u2028\u2029" else ch
                   for ch in str(value))
    return "    " + flat


def rate(value):
    return "unmeasured" if value is None else f"{value * 100:.2f}%"


def markdown(saved):
    result = saved.result
    rows = result.rows
    out = ["# Local detection review", "", literal(saved.title), "",
           f"Case `{saved.case_id}` · Review `{saved.id}` · Revision {saved.revision}",
           "", f"Saved {saved.created_at.isoformat()} · Replay digest `{saved.digest}`", "",
           "## Evidence and limits", "",
           f"- Original association `{saved.association_id}`, revision {saved.association_revision}",
           f"- Original SHA-256 `{saved.sha256}`",
           f"- Dataset `{result.dataset_sha256}` · Labels `{result.label_revision_sha256}`",
           f"- Mapping `{result.mapping_sha256}` · Split `{result.split_sha256}`",
           f"- Evaluator `{result.engine}` · Backend `{result.backend}`",
           f"- Included {result.total} · Paired {result.paired} · Excluded {len(result.excluded)}",
           "- Reopened after restore" if saved.restored else "- Created on this profile",
           "- Previously reviewed source" if saved.prior_exposure else "- No earlier comparison exposure recorded here",
           "", "This assessment uses supplied event labels. Independent holdout status and complete source "
           "coverage are unverified. It establishes no observed alert, prevention, native equivalence or deployment.",
           "", "The report omits raw evidence, source values and rule literals. Owner text and event IDs remain. "
           "Retain the private profile. The ordinary case export omits comparisons and decisions.", ""]
    if saved.options.start:
        out.extend(["Inclusive event time window", "", literal(f"{saved.options.start} through {saved.options.end}"), ""])
    if saved.tuning_association_id:
        out.extend([f"Separate tuning origin `{saved.tuning_association_id}` · "
                    f"Revision {saved.tuning_association_revision} · `{saved.tuning_sha256}`", ""])
    out.extend(["## Rule comparison", ""])
    for label, rule, key in (("Baseline", saved.baseline, result.baseline_rule_sha256),
                             ("Candidate", saved.candidate, result.candidate_rule_sha256)):
        out.extend([f"### {label}", "", literal(rule.name), "", f"Rule digest `{key}`", ""])
        for i, branch in enumerate(rule.any, 1):
            out.append(literal(f"Alternative {i}: " + " AND ".join(
                f"{condition.field} {condition.op} [redacted] ({'exact case' if condition.case_sensitive else 'ignore case'})"
                for condition in branch.all)))
        out.append("")
    out.extend(["The scored event IDs match." if result.comparable else
                "**Incomparable.** No direct delta is reported. Review unknowns and the paired subset separately.",
                "", "| Rule | Scored | TP | FP | TN | FN | Unknown | Precision | Recall | False positive rate |",
                "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|"])
    for name, m in (("Baseline", result.baseline), ("Candidate", result.candidate)):
        unknown = sum(getattr(row, name.lower()) == "unknown" for row in rows)
        out.append(f"| {name} | {m.scored}/{m.total} | {m.tp} | {m.fp} | {m.tn} | {m.fn} | "
                   f"{unknown} | {rate(m.precision)} | {rate(m.recall)} | "
                   f"{rate(m.false_positive_rate)} |")
    out.extend(["", f"Events with unknown or disputed labels: {result.baseline.unlabelled}. "
                "The Unknown column includes every unresolved rule outcome, regardless of label."])
    if result.comparable:
        out.extend(["", f"Candidate minus baseline changes false alarms by {result.delta['fp']:+} "
                    f"and misses by {result.delta['fn']:+}."])
    out.extend(["", "Check benign alternatives, missing fields, clock disagreement and label quality "
                "before preferring either rule.", "", "### Warnings", ""])
    out.extend(literal(s) for s in result.warnings)
    out.extend(["", "## Evidence ledger", "", "All offsets refer to the original above. The end byte is excluded.", ""])
    for row in rows:
        out.append(literal(f"{'*' if row.changed else '-'} {row.event_id} [{row.start},{row.end}) "
                           f"{row.sha256} {row.label} {row.baseline} -> {row.candidate}"))
    for item in result.excluded:
        out.append(literal(f"Excluded {item.event_id} [{item.start},{item.end}) {item.sha256} {item.reason}"))
    if saved.audit_trail is not None:
        trace = saved.audit_trail
        out.extend(["", "## Supplied audit export", "",
                    f"Window {trace.window_id} · binding SHA-256 {trace.binding_sha256}",
                    f"Association {trace.source.association_id} revision {trace.source.association_revision}",
                    f"Original SHA-256 {trace.source.sha256}", ""])
        for link in trace.links:
            out.append(literal(f"Projected [{link.projected.start},{link.projected.end}) {link.projected.sha256} "
                               f"from supplied [{link.source.start},{link.source.end}) {link.source.sha256}"))
    out.extend(["", "## Owner review", ""])
    if not saved.decisions:
        out.append("No preference recorded.")
    for entry in saved.decisions:
        out.extend([f"- {entry.created_at.isoformat()} · Owner · {entry.decision.replace('_', ' ')}",
                    "", "    " + literal(entry.reason), ""])
    return "\n".join(out) + "\n"
