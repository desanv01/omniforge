"""Offline scale and replay observations. Only generated rows in temporary storage."""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter, process_time
import tracemalloc
from uuid import uuid4

from infra.migration import candidate, source6, training


def measure(count):
    if count not in (1, 16, 17, 1024, 1025):
        raise ValueError("unregistered tier")
    with TemporaryDirectory() as parent:
        root = Path(parent).resolve() / "candidate"
        manifest, _ = training.training()
        if count < 1000:
            rows = [source6.case_item(source6.synthetic_case_row(i), scope="North", ordinal=i)
                    for i in range(1, count + 1)]
        else:
            rows = [dict(manifest["items"][14], ordinal=i, key=str(i)) for i in range(1, count + 1)]
        manifest.update(items=rows, inventory_sha256=sha256(candidate.encode(rows)).hexdigest())
        args = dict(owner=str(uuid4()), workspace=str(uuid4()), operation=str(uuid4()),
                    check=lambda scope: scope == "North")
        peaks = []
        started = perf_counter()
        cpu = process_time()
        tracemalloc.start()
        try:
            def observe(stage, completed):
                peaks.append(sum(p.stat().st_size for p in root.iterdir()))

            try:
                result = candidate.run(root, manifest, {}, fault=observe, **args)
            except candidate.CandidateError as exc:
                if count == 1025 and not root.exists():
                    return dict(records=count, refused_before_writes=True, reason=exc.code)
                raise
            if count == 1025 or result["completed"] != count or not result["ready"]:
                raise ValueError("unexpected batch outcome")
            elapsed = perf_counter() - started
            if result != candidate.compare(root, manifest, {}, **args):
                raise ValueError("independent mismatch")
            replay = perf_counter()
            if candidate.run(root, manifest, {}, **args) != result:
                raise ValueError("replay changed")
            return dict(records=count, import_seconds=round(elapsed, 4), records_per_second=round(count/elapsed, 2),
                        replay_seconds=round(perf_counter()-replay, 4), sampled_storage_bytes=max(peaks),
                        python_peak_bytes=tracemalloc.get_traced_memory()[1],
                        cpu_seconds_including_replay=round(process_time()-cpu, 4))
        finally:
            tracemalloc.stop()


if __name__ == "__main__":
    import json
    for tier in (1, 16, 17, 1024, 1025):
        print(json.dumps(measure(tier)), flush=True)
