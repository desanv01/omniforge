"""Authenticated API timings on Main's disposable, synthetic Group 3 profile.

Run alone in the fixture process. The cancellation synchronization point is
process-wide. Main owns the outer process deadline, machine metadata, actual
cold launches and browser paint. No setup, discovery or service launch here.
"""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from statistics import median
from threading import Barrier, Event
from time import perf_counter_ns
from unittest.mock import patch

from services.api.defense import engine, store
from services.api.defense.engine_inputs import MAX_BYTES, MAX_ROWS, encoded
from tests.integration.core.group3_defense import CHECK, ORIGINAL, cases, client, create, post, sample
from tests.integration.core.group3_operations import advance
from tests.integration.core.group3_research import get

SAMPLES = 30
TARGET_MS = {"preview": 2000, "compare": 3000, "reopen": 1000, "cancel_ack": 1000, "settle": 10000}
MS = 1_000_000


def _large():
    # Repeat the known eight outcomes, varying both identity and features.
    rows = []
    for block in range(125):
        for event in sample():
            event["event_id"] += f"-{block:03d}"
            event["fields"]["service"] = "svc-" + event["event_id"]
            rows.append(encoded(event))
    return b"\r\n".join(rows) + b"\r\n"


def _verify(data, count, result):
    """Independent expected outcomes and exact original byte intervals."""
    lines = data.splitlines(keepends=True)
    CHECK(len(lines) == len(result["rows"]) == result["total"] == result["paired"] == count
          and result["comparable"] and not result["excluded"]
          and result["source_sha256"] == sha256(data).hexdigest(), "full paired sample")
    changed, seen, offset = [], set(), 0
    for line, row in zip(lines, result["rows"], strict=True):
        raw = line.removesuffix(b"\r\n")
        identity = json.loads(raw)["event_id"]
        code = identity.split("-")[0]
        left = code in {"P1", "P2", "P3", "N1", "N2"}
        right = code in {"P1", "P2", "N1"}
        CHECK(identity not in seen and row["event_id"] == identity and row["paired"]
              and row["label"] == ("attack" if code.startswith("P") else "benign")
              and row["baseline"] == ("match" if left else "no_match")
              and row["candidate"] == ("match" if right else "no_match")
              and row["changed"] == (left != right), "known event outcome")
        CHECK((row["start"], row["end"], row["sha256"]) ==
              (offset, offset + len(raw), sha256(raw).hexdigest()), "original citation")
        if left != right:
            changed.append(identity)
        seen.add(identity)
        offset += len(line)
    for side, counts in (("baseline", (3, 2, 2, 1)), ("candidate", (2, 1, 3, 2))):
        CHECK([result[side][k] for k in ("tp", "fp", "tn", "fn")] ==
              [n * (count // 8) for n in counts], "known confusion matrix")
    return changed


def _summary(times, target):
    values = sorted(t for t in times if t is not None)
    n = len(values)
    summary = {"samples": n, "failures": len(times) - n, "target_ms": target,
               "observations_ms": [None if t is None else t / MS for t in times]}
    if n:
        p95 = values[(95 * n + 99) // 100 - 1]
        summary.update(median_ms=median(values) / MS, p95_ms=p95 / MS, worst_ms=values[-1] / MS,
                       over_or_at_target=sum(t >= target * MS for t in values),
                       meets_p95=p95 < target * MS if n >= SAMPLES and n == len(times) else None)
    return summary


def _cancel(control, worker, pool, base, saved, timings):
    # Hold the request at the real CPU boundary until the stop is acknowledged.
    # Settlement includes scoring the entire input, discarding it and returning
    # the execution response. The pre-stop setup and status reads are untimed.
    path = base + "/operations"
    draft = {"comparison_id": saved["id"], "expected_case_revision": 2,
             "expected_revision": saved["revision"]}
    reserved = advance(control, path, post(control, path, draft), "reserve")
    item = path + "/" + reserved["id"]
    entered, release = Event(), Event()
    evaluate = engine.compare
    scores = []

    def gated(*args, **kwargs):
        entered.set()
        CHECK(release.wait(20), "release evaluator")
        result = evaluate(*args, **kwargs)
        scores.append(result["result_sha256"])
        return result

    with patch.object(engine, "compare", gated):
        execution = pool.submit(advance, worker, path, reserved, "execute")
        try:
            CHECK(entered.wait(20), "running evaluator")
            active = get(control, item)["status"]
            CHECK(active["state"] == "running" and not active["external"], "local replay")
            timings["cancel_ack"].append(None)
            timings["settle"].append(None)
            start = perf_counter_ns()
            stopped = advance(control, path, active, "stop")
            ack = perf_counter_ns()
        finally:
            release.set()
            done = execution.result(timeout=25)
            end = perf_counter_ns()
    CHECK(stopped["state"] == "stopping" and stopped["id"] == reserved["id"], "acknowledged stop")
    timings["cancel_ack"][-1] = ack - start
    CHECK(scores == [saved["result"]["result_sha256"]] and done["state"] == "canceled"
          and done["id"] == stopped["id"] and done["attempt_id"] == reserved["attempt_id"]
          and not done["entry_id"] and done == get(control, item)["status"], "late work settled")
    cases.ok(control.get(item + "/result"), 409, "no late publication")
    timings["settle"][-1] = end - start


def _round(http, worker, pool, base, request, expected, timings, ids):
    # Each POST uses a fresh key. Time through authenticated response decode,
    # excluding the independent fixture checks and preparation for the next call.
    timings["preview"].append(None)
    start = perf_counter_ns()
    preview = post(http, base + "/selections/preview", request)
    end = perf_counter_ns()
    CHECK(preview == expected, "deterministic preview")
    timings["preview"][-1] = end - start

    path = base + "/comparisons"
    timings["compare"].append(None)
    start = perf_counter_ns()
    saved = post(http, path, request)
    end = perf_counter_ns()
    CHECK(saved["result"] == expected and saved["id"] not in ids
          and saved["association_id"] == request["association_id"], "new exact comparison")
    ids.add(saved["id"])
    timings["compare"][-1] = end - start

    item = path + "/" + saved["id"]
    timings["reopen"].append(None)
    start = perf_counter_ns()
    reopened = get(http, item)
    end = perf_counter_ns()
    CHECK(reopened == saved, "unchanged saved comparison")
    timings["reopen"][-1] = end - start
    _cancel(http, worker, pool, base, saved, timings)


def _pair(http, worker, pool, data, expected, isolated):
    # Separate ASGI lifespans, clients, case locks and evidence associations.
    # Both use the same synthetic profile and borrowed database pool.
    first, second = create(http, data), create(worker, data)
    CHECK(first[0] != second[0] and first[1]["association_id"] != second[1]["association_id"],
          "independent cases")
    gate = Barrier(2, timeout=20)

    def measure(connection, fixture):
        base, request = fixture
        path = base + "/comparisons"
        gate.wait()
        start = perf_counter_ns()
        saved = post(connection, path, request)
        end = perf_counter_ns()
        CHECK(saved["result"] == expected and saved["association_id"] == request["association_id"]
              and saved["case_id"] == base.split("/")[-2], "concurrent result binding")
        return start, end, saved["id"]

    other = pool.submit(measure, worker, second)
    try:
        left = measure(http, first)
    finally:
        right = other.result(timeout=25)
    overlap = min(left[1], right[1]) - max(left[0], right[0])
    CHECK(overlap > 0 and left[2] != right[2], "overlapping independent comparisons")
    times = [end - start for start, end, _ in (left, right)]
    return {**_summary(times, TARGET_MS["compare"]), "rows_each": 1000, "bytes_each": len(data),
            "overlap_ms": overlap / MS, "wall_ms": (sum(times) - overlap) / MS,
            "worst_minus_isolated_p95_ms": max(times) / MS - isolated["p95_ms"]}


def run(profile):
    """Use only a caller-provisioned synthetic profile. Stop on first failure."""
    report = {"complete": False, "failures": 0, "samples_requested": SAMPLES,
              "method": "Authenticated TestClient through JSON decode, nearest-rank p95",
              "cancel": "Running replay held before scoring until stop response, settlement from stop request",
              "fixtures": {}}
    started = perf_counter_ns()
    deadline = started + 300_000 * MS
    with client(profile) as http, client(profile) as worker, ThreadPoolExecutor(max_workers=1) as pool:
        for count, data in ((8, ORIGINAL), (1000, _large())):
            CHECK(len(data) <= MAX_BYTES and count <= MAX_ROWS and SAMPLES + 1 <= store.MAX_ENTRIES
                  and 6 * (SAMPLES + 1) + 1 <= store.MAX_OPERATIONS, "fixture bounds")
            base, request = create(http, data)
            expected = post(http, base + "/selections/preview", request)
            changed = _verify(data, count, expected)
            # Selection, digest and keys fit within 4 KiB for these fixed rules.
            size = len(encoded(expected)) + 4096
            CHECK(size <= store.MAX_BODY and (SAMPLES + 1) * size <= store.CASE_BYTES, "case budget")
            entry = {"rows": count, "bytes": len(data), "changed_ids": changed,
                     "rules": {k: request[k] for k in ("baseline", "candidate")},
                     **{key: expected[key] for key in ("baseline", "candidate", "engine", "backend",
                        "source_sha256", "result_sha256", "baseline_rule_sha256", "candidate_rule_sha256")}}
            report["fixtures"][str(count)] = entry
            ids = set()
            for mode, rounds in (("warmup", 1), ("warm", SAMPLES)):
                timings = {key: [] for key in TARGET_MS}
                try:
                    for _ in range(rounds):
                        CHECK(perf_counter_ns() < deadline, "measurement budget")
                        _round(http, worker, pool, base, request, expected, timings, ids)
                except Exception:
                    # Never copy raw request details or exception text into evidence.
                    stage = next((k for k, t in timings.items() if t and t[-1] is None), "setup or budget")
                    report.update(failures=1, failed_stage=f"{count} {mode} {stage}")
                entry[mode] = {k: _summary(times, TARGET_MS[k]) for k, times in timings.items()}
                if report["failures"]:
                    return report
            actual = get(http, base + "/overview")["comparisons"]
            CHECK(len(actual) == len(ids) == SAMPLES + 1 and {row["id"] for row in actual} == ids
                  and len({row["digest"] for row in actual}) == 1, "one result per measured save")
            if count == 1000:
                try:
                    CHECK(perf_counter_ns() < deadline, "pair budget")
                    report["concurrent_compare"] = _pair(http, worker, pool, data, expected,
                                                         entry["warm"]["compare"])
                except Exception:
                    report.update(failures=1, failed_stage="concurrent pair")
                    return report
    report["elapsed_ms"] = (perf_counter_ns() - started) / MS
    CHECK(perf_counter_ns() < deadline, "measurement budget")
    report["complete"] = True
    return report
