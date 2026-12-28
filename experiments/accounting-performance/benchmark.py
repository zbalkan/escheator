"""E08: synthetic userspace accounting baseline, no live collector or host policy."""
import argparse
import json
import math
import platform
import resource
import tempfile
import time
from pathlib import Path

from escheator import Framer, Grant, Store, Tracker


def target_index(index, inventory_size, pattern):
    if pattern == "hot":
        return 0
    if pattern == "distinct":
        return index % inventory_size
    raise ValueError("unknown workload pattern")


def expected_observed(inventory_size, records, pattern):
    if pattern == "hot":
        return 1 if records else 0
    if pattern == "distinct":
        return min(inventory_size, records)
    raise ValueError("unknown workload pattern")


def grant(index):
    return Grant("bench_source_t", f"bench_{index}_t", "file", "read")


def event(index):
    return dict(result=0, denied=0, requested=1, audited=1,
                requested_unknown=0, denied_unknown=0, audited_unknown=0,
                requested_perms="read", audited_perms="read",
                scontext="u:r:bench_source_t:s0",
                tcontext=f"u:object_r:bench_{index}_t:s0", tclass="file")


def percentile(values, p):
    if not values:
        return None
    return sorted(values)[math.ceil(p * len(values)) - 1]


def measure(fn):
    wall, cpu = time.perf_counter_ns(), time.process_time_ns()
    result = fn()
    return result, {"wall_ms": (time.perf_counter_ns() - wall) / 1e6,
                    "cpu_ms": (time.process_time_ns() - cpu) / 1e6}


def run(inventory_size, records, pattern, checkpoint_bytes=1 << 20, *, store_factory=Store):
    import duckdb

    if not 1 <= inventory_size <= 250000 or not 1 <= records <= 500000:
        raise ValueError("benchmark outside bounded workload")
    if pattern not in ("hot", "distinct") or checkpoint_bytes < 1:
        raise ValueError("invalid workload")
    expected = expected_observed(inventory_size, records, pattern)
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        fixture = root / "events.ndjson"
        # Generate outside measured ingestion. File creation is not collector cost.
        with fixture.open("wb") as stream:
            for i in range(records):
                stream.write((json.dumps(event(target_index(i, inventory_size, pattern)),
                                         separators=(",", ":")) + "\n").encode())
        input_bytes = fixture.stat().st_size
        grants = {grant(i) for i in range(inventory_size)}
        db_path = root / "state.duckdb"
        store, opening = measure(lambda: store_factory(db_path))
        try:
            changed, initialise = measure(lambda: store.initialise("benchmark", grants, 1))
            if not changed:
                raise RuntimeError("fresh benchmark inventory not initialised")
            del grants
            tracker, tracker_setup = measure(lambda: Tracker(store))
            framer = Framer()
            flushes = []
            chunks = []
            dirty_counts = []

            def flush():
                dirty_counts.append(len(tracker.dirty))
                _, timing = measure(tracker.flush)
                flushes.append(timing)

            def ingest():
                buffered = 0
                with fixture.open("rb") as stream:
                    for part in iter(lambda: stream.read(65536), b""):
                        before = time.perf_counter_ns()
                        tracker.health["stdout_bytes"] += len(part)
                        for item in framer.feed(part):
                            tracker.activity(item)
                        chunks.append((time.perf_counter_ns() - before) / 1e6)
                        buffered += len(part)
                        if buffered >= checkpoint_bytes:
                            flush()
                            buffered = 0
                if buffered or tracker.dirty:
                    flush()

            _, ingestion = measure(ingest)
            summary, reporting = measure(store.summary)
            if (framer.invalid or framer.buffer or framer.discard
                    or tracker.health["invalid_events"]
                    or tracker.health["json_records"] != records
                    or tracker.health["stdout_bytes"] != input_bytes
                    or tracker.health["first_observations"] != expected
                    or summary["observed_count"] != expected
                    or summary["pending_count"] != inventory_size - expected
                    or summary["coverage_qualified"]):
                raise RuntimeError("accounting mismatch")
            if any(grant(i) in tracker.pending for i in range(expected)):
                raise RuntimeError("unexpected grant identity")
            complete, renewal = measure(lambda: tracker.flush(minutes=1))
            renewed, renewal_report = measure(store.summary)
            if (not complete or renewed["last_review_count"] != inventory_size - expected
                    or renewed["pending_count"] != inventory_size
                    or renewed["coverage_qualified"]):
                raise RuntimeError("cycle renewal mismatch")
        finally:
            _, closing = measure(store.close)

        result = {
            "scope": "synthetic userspace only; input generation excluded from ingestion",
            "python": platform.python_version(), "duckdb": duckdb.__version__,
            "kernel": platform.release(), "inventory": inventory_size,
            "pattern": pattern, "records": records, "expected_observed": expected,
            "observed": summary["observed_count"],
            "received": tracker.health["json_records"],
            "review_count": renewed["last_review_count"],
            "input_bytes": input_bytes, "database_bytes": db_path.stat().st_size,
            "peak_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            "coverage_qualified": False,
            "stages": {"open": opening, "initialise": initialise, "tracker_setup": tracker_setup,
                       "ingestion_with_checkpoints": ingestion, "report": reporting,
                       "renewal": renewal, "renewal_report": renewal_report, "close": closing},
            "records_per_second": records / (ingestion["wall_ms"] / 1000),
            "checkpoint_bytes": checkpoint_bytes, "checkpoint_count": len(flushes),
            "peak_dirty_ids": max(dirty_counts, default=0),
            "checkpoint_total_wall_ms": sum(f["wall_ms"] for f in flushes),
            "checkpoint_total_cpu_ms": sum(f["cpu_ms"] for f in flushes),
            "checkpoint_p95_wall_ms": percentile([f["wall_ms"] for f in flushes], .95),
            "chunk_p50_wall_ms": percentile(chunks, .5),
            "chunk_p95_wall_ms": percentile(chunks, .95),
            "chunk_p99_wall_ms": percentile(chunks, .99),
        }
        return result


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--inventory", type=int, required=True)
    p.add_argument("--records", type=int, required=True)
    p.add_argument("--pattern", choices=("hot", "distinct"), required=True)
    args = p.parse_args()
    print(json.dumps(run(args.inventory, args.records, args.pattern), sort_keys=True))
