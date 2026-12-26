"""Opt-in warm timings for one fresh, disposable Workbench QA profile.

The caller owns the migrated database, local Docker prerequisite and teardown.
No fixture paths, requests, identifiers, cookies or exception messages in output.
"""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from math import ceil
import re
from shutil import disk_usage
from statistics import median
from time import monotonic, perf_counter_ns, process_time_ns, sleep
from uuid import UUID, uuid4

from sqlalchemy import text

from services.api.review import example
from tests.integration.core.group5_workbench import Witness, cases, client, post, review

SAMPLES = 30
TARGET_MS = dict(reopen_link=500, source_preview=1500, first_relationship_view=750,
                 admission_100=3000, fixed_example=15000, cancel_ack=500, cancel_settle=5000)
PAGE = b"<p>Review ready</p>\r\n<p>Second label: Review ready</p>".ljust(65)
SOURCE = b"# Review ready\n# Second label: Review ready\n".ljust(98) + b"\n"


def _summary(values, failures, warmup, target):
    ordered = sorted(values)
    count = len(ordered)
    p95 = ordered[ceil(.95 * count) - 1] if count else None
    return dict(samples=count, failures=len(failures), skipped=SAMPLES-count-len(failures),
                failure_types={name: failures.count(name) for name in sorted(set(failures))},
                warmup_failure=warmup, median_ms=round(median(ordered), 3) if count else None,
                p95_ms=round(p95, 3) if count else None, max_ms=round(ordered[-1], 3) if count else None,
                target_p95_ms=target, target_met=warmup is None and count == SAMPLES and p95 <= target)


def _series(report, deadline, names, sample, *, worker=False):
    """One untimed warmup. Keep failed attempts, never replace them with retries."""
    rows, failures, warmup = [], [], None
    for index in range(SAMPLES + 1):
        if monotonic() >= deadline:
            if not index:
                warmup = "budget_exhausted"
            break
        try:
            values = sample(index)
            cases.require(len(values) == len(names) and all(n >= 0 for n in values), "clock")
            if index:
                rows.append(values)
        except Exception as error:
            reason = type(error).__name__
            if not index:
                warmup = reason
                break
            failures.append(reason)
            # Never dispatch another observation after an unconfirmed settlement.
            if worker or len(failures) >= 3:
                break
    for position, name in enumerate(names):
        report[name] = _summary([row[position] / 1_000_000 for row in rows], failures, warmup, TARGET_MS[name])


def _case(http, label):
    case = post(http, cases.CASES, {"title": label}, status=201)
    return cases.CASES + "/" + case["id"]


def _grant(http, path):
    return cases.ok(http.get(path + "/review/links"), 200, "grant").json()["access_revision"]


def _readers(http):
    """Small two-passage case, a single reviewed member and a three-node selection."""
    path = _case(http, "Training handbook")
    page = review.attach(http, path, 1, "handbook.html", PAGE)
    source = review.attach(http, path, 2, "handbook.py", SOURCE)
    grant = _grant(http, path)
    links = path + "/review/links"
    saved = post(http, links, dict(expected_revision=3, access_revision=grant, page=page, member=source,
                                  reason="Compare the second labels."), status=201)
    for side, pin in (("page", page), ("member", source)):
        cases.require(saved[side]["start_byte"] == pin["start_byte"] and
                      saved[side]["passage_sha256"] == sha256(b"Review ready").hexdigest(), "second label")
    origin = {k: source[k] for k in ("association_id", "association_revision", "sha256")}
    selection = dict(mode="files", repository="Handbook", revision=None, origins=[origin])

    def work(version, action, payload):
        return review.workspace(http, path, grant, 3, version, action, payload)["result"]

    asset = work(0, "relation_asset", dict(label="Handbook", aliases=[], provenance="declared",
                 observed_at=None, freshness="unknown", status="unresolved", reason="Training document"))["id"]
    left = work(1, "relation_anchor", dict(kind="link", id=saved["id"], side="page"))["id"]
    right = work(2, "relation_anchor", dict(kind="link", id=saved["id"], side="member"))["id"]
    scope = work(3, "relation_select", dict(label="Selected", node_ids=[asset, left, right]))["id"]
    edge = work(4, "relation_declare", dict(selection_id=scope, source=asset, target=left, predicate="references",
                provenance="declared", status="unresolved", reason="Compare the two separate observations.",
                citations=[dict(id=left, stance="support"), dict(id=right, stance="contradiction")],
                valid_from=None, valid_until=None, previous_id=None))["id"]
    query = dict(selection_id=scope, root=asset, radius=1, predicate=None, status=None)

    def reopen(_):
        start = perf_counter_ns()
        current = cases.ok(http.get(links + "/" + saved["id"]), 200, "reopen").json()
        elapsed = perf_counter_ns() - start
        cases.require(current == saved, "link retention")
        return (elapsed,)

    def preview(_):
        start = perf_counter_ns()
        data = work(5, "source_preview", selection)
        elapsed = perf_counter_ns() - start
        member, = data["members"]
        cases.require(member["association_id"] == source["association_id"] and member["bytes"] == len(SOURCE)
                      and member["sha256"] == sha256(SOURCE).hexdigest(), "source preview")
        return (elapsed,)

    def view(_):
        start = perf_counter_ns()
        result = work(5, "relation_view", query)
        elapsed = perf_counter_ns() - start
        graph = json.loads(result["payload"])
        cases.require(sha256(result["payload"].encode()).hexdigest() == result["reportSha256"]
                      and not graph["partial"] and {n["id"] for n in graph["nodes"]} == {asset, left, right}
                      and [row["id"] for row in graph["edges"]] == [edge], "scoped relationship")
        return (elapsed,)

    return dict(reopen_link=reopen, source_preview=preview, first_relationship_view=view)


def _recording(index):
    """Same 129,721-byte synthetic HAR shape as the retained Group 4 warm series."""
    entries = []
    for seq in range(100):
        url = f"https://training.invalid/run-{index:02d}/chapter-{seq % 10}"
        response = dict(status=200, content=dict(mimeType="text/plain; charset=utf-8",
                        text=f"Lesson {seq:02d}\n" + "Training handbook · Review ready.\n" * 30))
        if seq == 0:
            response = dict(status=302, redirectURL=f"/run-{index:02d}/chapter-1", content={})
        entries.append(dict(startedDateTime=f"2026-12-26T00:{seq // 60:02d}:{seq % 60:02d}Z",
                            time=5 + seq % 9, request=dict(method="GET", url=url), response=response))
    log = dict(version="1.2", creator=dict(name="Synthetic", version="1"), entries=entries)
    content = json.dumps(dict(log=log), ensure_ascii=False, separators=(",", ":"))
    cases.require(len(content.encode()) == 129721, "fixed recording size")
    return dict(kind="har", name=f"handbook-{index:02d}.har", retain_bodies=True, content=content)


def _admission(http, index):
    supplied = _recording(index)
    path = _case(http, f"Recording {index:02d}")
    grant = _grant(http, path)
    start = perf_counter_ns()
    result = review.workspace(http, path, grant, 1, 0, "preview", supplied)["result"]
    approved = dict(approval_id=result["approval_id"], digest=result["digest"], submission=supplied)
    saved = review.workspace(http, path, grant, 1, 0, "admit", approved)
    elapsed = perf_counter_ns() - start
    preview = result["preview"]
    cases.require(saved["version"] == 1 and saved["access_revision"] == grant and saved["case_revision"] == 1
                  and len(preview["exchanges"]) == 100
                  and preview["input_sha256"] == sha256(supplied["content"].encode()).hexdigest(), "admission pin")
    redacted = review.workspace(http, path, grant, 1, 1, "redacted", {"id": saved["result"]["id"]})
    entries = redacted["result"]["har"]["log"]["entries"]
    expected = json.loads(supplied["content"])["log"]["entries"]
    cases.require(len(entries) == 100 and all(
        a["request"] == b["request"] and a["response"]["status"] == b["response"]["status"]
        and "text" not in a["response"]["content"] for a, b in zip(entries, expected, strict=True)),
        "ordered saved exchanges")
    return (elapsed,)


def _fixed(_):
    # This runner admits no external URL, case bytes, shell or selectable command.
    start = perf_counter_ns()
    receipt = example.run(uuid4(), lambda: False)
    elapsed = perf_counter_ns() - start
    cases.require(receipt["clean"] is True and receipt["sha256"] == example.SHA256
                  and receipt["events"] == list(example.EVENTS), "isolated example")
    return (elapsed,)


def _cancel(http, index):
    """Count a cancellation only after observing this approval's actual running container."""
    path = _case(http, f"Cancel example {index:02d}")
    grant = _grant(http, path)
    preview = review.workspace(http, path, grant, 1, 0, "preview", {"kind": "example"})["result"]
    identity = preview["approval_id"]
    operation = "review-example-" + UUID(identity).hex + "-"
    docker = example._Docker()
    request = dict(approval_id=identity, digest=preview["digest"])
    with ThreadPoolExecutor(max_workers=1) as pool:
        pending = pool.submit(review.workspace, http, path, grant, 1, 0, "observe", request, status=409)
        until = monotonic() + 10
        while monotonic() < until and not pending.done():
            running = docker.query("ps", "--filter", f"label={example.LABEL}", "--filter", "status=running",
                                   "--format", "{{.Names}}", timeout=2)
            if re.fullmatch(operation + "[0-9a-f]{32}", running):
                break
            sleep(.05)
        else:
            raise TimeoutError("Active exercise not observed")
        start = perf_counter_ns()
        ack = review.workspace(http, path, grant, 1, 0, "cancel", {"approval_id": identity})
        acknowledged = perf_counter_ns()
        pending.result(timeout=example.LIMIT_SECONDS + 10)
        settled = perf_counter_ns()
    state = review.workspace(http, path, grant, 1, 1, "state", {})["result"]
    cases.require(ack["result"]["id"] == identity and not state["items"]
                  and any(row["id"] == identity and row["status"] == "canceled" for row in state["activity"])
                  and example.confirm_idle(), "confirmed cancellation without publication")
    return acknowledged - start, settled - start


def measure(profile):
    """Called only from an isolated synthetic pg(tag). Never run by discovery."""
    settings, engine, _, _ = profile
    area = settings.artifact_root
    cases.require(area.name == "artifacts" and area.parent.name == "core" and
                  re.fullmatch(r"OmniForge-Workbench-QA-[0-9]{8}-[a-zA-Z0-9]{1,39}", area.parent.parent.name),
                  "disposable Workbench QA profile required")
    with engine.connect() as conn:
        cases.require(conn.execute(text("SELECT NOT EXISTS (SELECT FROM cases)")).scalar_one(), "fresh QA profile")
    deadline = monotonic() + 12 * 60
    started = process_time_ns()
    metrics = {}
    report = dict(metrics=metrics, warm_samples=SAMPLES, excluded_warmups_per_series=1,
                  inputs=dict(page_bytes=len(PAGE), source_bytes=len(SOURCE), graph_nodes=3, graph_edges=1,
                              exchanges=100, har_bytes=129721),
                  scope="Paired ASGI requests. Fixed example uses the isolated runner directly. "
                        "Cancellation uses the active Review example via ASGI. No UI or cold startup.",
                  disk_free_before_bytes=disk_usage(area).free)
    with client(profile, Witness()) as http:
        for name, sample in _readers(http).items():
            _series(metrics, deadline, (name,), sample)
        _series(metrics, deadline, ("admission_100",), lambda i: _admission(http, i))
        ready = example.available() and example.confirm_idle()
        if ready:
            _series(metrics, deadline, ("fixed_example",), _fixed, worker=True)
            if metrics["fixed_example"]["target_met"] or metrics["fixed_example"]["samples"] == SAMPLES:
                _series(metrics, deadline, ("cancel_ack", "cancel_settle"), lambda i: _cancel(http, i), worker=True)
        for name in ("fixed_example", "cancel_ack", "cancel_settle"):
            if name not in metrics:
                metrics[name] = _summary([], [], "worker_unavailable" if not ready else "runner_incomplete",
                                         TARGET_MS[name])
        report["worker_idle_confirmed"] = example.confirm_idle()
    report["disk_free_after_bytes"] = disk_usage(area).free
    report["probe_process_cpu_ms"] = round((process_time_ns() - started) / 1_000_000, 3)
    report["complete"] = report["worker_idle_confirmed"] and all(m["samples"] == SAMPLES for m in metrics.values())
    report["all_targets_met"] = report["complete"] and all(m["target_met"] for m in metrics.values())
    return report
