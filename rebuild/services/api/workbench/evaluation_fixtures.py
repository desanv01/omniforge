"""Versioned synthetic origin splits. Candidate functions receive only a query and choices."""
from dataclasses import dataclass

VERSION = "workbench-local-examples-v1"
ANSWERS = "workbench-local-answers-v1"


@dataclass(frozen=True, slots=True)
class Example:
    origin: str
    query: str
    choices: tuple[str, ...]


_COHORTS = {
    "documents": (
        (Example("manual-a", "review note", ("Blank page", "The review note is ready")),
         Example("manual-b", "owner guide", ("Guide for the Owner", "Weekly summary")),
         Example("manual-c", "travel receipt", ("Receipt book", "Travel notes")),
         Example("manual-d", "import steps", ("Summary", "Import Steps for training"))),
        (Example("chapter-a", "change log", ("Old draft", "Daily change log")),
         Example("chapter-b", "audit summary", ("Calendar", "Summary of the audit")),
         Example("chapter-c", "paper copy", ("Paper archive", "Copy count")),
         Example("chapter-d", "training case", ("TRAINING case history", "Sample outline")))),
    "tasks": (
        (Example("check-a", "report totals", ("Verify report totals", "List columns")),
         Example("check-b", "example count", ("Read note", "Count example rows")),
         Example("check-c", "archive date", ("Archive size", "Date field")),
         Example("check-d", "draft review", ("Review the draft", "Summary"))),
        (Example("receipt-a", "copy size", ("Compare copy size", "Training task")),
         Example("receipt-b", "receipt check", ("Check the receipt", "Check totals")),
         Example("receipt-c", "column list", ("Column totals", "List receipts")),
         Example("receipt-d", "sample table", ("Fixture summary", "Sample Table overview")))),
    "detection": (
        (Example("event-a", "sample event", ("Recorded sample event", "Supplied row")),
         Example("event-b", "unknown time", ("Clock reading", "Time unknown")),
         Example("event-c", "recorded gap", ("Recorded example", "Inventory gap")),
         Example("event-d", "coverage note", ("Coverage Note", "Overview"))),
        (Example("window-a", "event label", ("Supplied event label", "Counter")),
         Example("window-b", "late arrival", ("Arrival marked late", "Observation")),
         Example("window-c", "missing outcome", ("Missing time", "Outcome recorded")),
         Example("window-d", "unconfirmed alias", ("Alias unconfirmed", "Draft")))),
}


def origins(scope):
    return _COHORTS[scope]


def answers(scope, split):
    """Top cited choice, -1 for an expected absence, None for an unjudged example."""
    if split == "tuning":
        return {"documents": (1, 0, -1, 1), "tasks": (0, 1, -1, 0), "detection": (0, 1, -1, 0)}[scope]
    if split == "held_out":
        return {"documents": (1, 1, -1, 0), "tasks": (0, 0, -1, 1), "detection": (0, 0, -1, None)}[scope]
    raise ValueError()
