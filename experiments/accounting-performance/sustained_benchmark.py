"""E11: sustained accounting, repeated renewal and full-inventory checkpoints.

No collector, real-time duration, policy change, forced DB checkpoint or GC.
Each invocation uses one fresh file-backed database and one long-lived process.
"""
import argparse
import json
import platform
import resource
import tempfile
from pathlib import Path

from benchmark import event, grant, measure
from batch_benchmark import staged
from escheator import Framer, Tracker


PATTERNS = ("hot", "distinct", "full")


def work_size(n, pattern):
    if pattern == "hot":
        return min(100000, n), 1
    if pattern == "distinct":
        count = min(100000, max(1, n // 2))
        return count, count
    if pattern == "full":
        return n, n
    raise ValueError("unknown workload")


def resources(path):
    status = Path("/proc/self/status").read_text()
    rss = next(int(line.split()[1]) for line in status.splitlines()
               if line.startswith("VmRSS:"))
    wal = Path(str(path) + ".wal")
    return dict(rss_kib=rss, peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                descriptors=len(list(Path("/proc/self/fd").iterdir())),
                database_bytes=path.stat().st_size if path.exists() else 0,
                wal_bytes=wal.stat().st_size if wal.exists() else 0)


def fixture(path, n, pattern):
    records, expected = work_size(n, pattern)
    with path.open("wb") as stream:
        for i in range(records):
            row = event(0 if pattern == "hot" else i)
            stream.write((json.dumps(row, separators=(",", ":")) + "\n").encode())
    return records, expected


def run(n, rounds, batch, emit):
    import duckdb
    if not 2 <= n <= 250000 or not 1 <= rounds <= 12 or batch not in (4096, 16384):
        raise ValueError("invalid bounded workload")
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        fixtures = {}
        for pattern in PATTERNS:
            path = root / (pattern + ".ndjson")
            fixtures[pattern] = (path, *fixture(path, n, pattern))
        db_path = root / "state.duckdb"
        store = staged(batch)(db_path)
        try:
            if not store.initialise("sustained", {grant(i) for i in range(n)}, 1):
                raise RuntimeError("fresh state did not initialise")
            tracker = Tracker(store)
            emit(dict(kind="initial", batch_rows=batch, inventory=n, rounds=rounds,
                      python=platform.python_version(), duckdb=duckdb.__version__,
                      resources=resources(db_path), coverage_qualified=False))
            for cycle in range(1, rounds * len(PATTERNS) + 1):
                pattern = PATTERNS[(cycle - 1) % len(PATTERNS)]
                path, records, expected = fixtures[pattern]
                before = dict(tracker.health)
                framer = Framer()
                def ingest():
                    with path.open("rb") as stream:
                        for chunk in iter(lambda: stream.read(65536), b""):
                            tracker.health["stdout_bytes"] += len(chunk)
                            for item in framer.feed(chunk):
                                tracker.activity(item)
                _, ingestion = measure(ingest)
                dirty = len(tracker.dirty)
                if (framer.invalid or framer.buffer or framer.discard
                        or tracker.health["invalid_events"] != before["invalid_events"]
                        or tracker.health["json_records"] - before["json_records"] != records
                        or tracker.health["first_observations"] - before["first_observations"] != expected
                        or dirty != expected or len(tracker.pending) != n - expected
                        or any(grant(i) in tracker.pending for i in range(expected))):
                    raise RuntimeError("cycle input accounting mismatch")
                before_flush = resources(db_path)
                changed, checkpoint = measure(tracker.flush)
                summary = store.summary()
                if (changed or tracker.dirty or summary["observed_count"] != expected
                        or summary["pending_count"] != n - expected or summary["coverage_qualified"]):
                    raise RuntimeError("checkpoint accounting mismatch")
                after_flush = resources(db_path)
                complete, renewal = measure(lambda: tracker.flush(minutes=1))
                report = store.summary()
                wrong_review = store.db.execute(
                    "SELECT count(*) FROM last_review JOIN inventory USING(id) "
                    "WHERE CAST(substr(target_type, 7, length(target_type)-8) AS INTEGER) < ?",
                    [expected]).fetchone()[0]
                if (not complete or wrong_review or report["last_review_count"] != n - expected
                        or report["cycle"]["review_cycle"] != cycle
                        or report["observed_count"] != 0 or len(tracker.pending) != n
                        or tracker.dirty or report["coverage_qualified"]):
                    raise RuntimeError("cycle renewal mismatch")
                emit(dict(kind="cycle", batch_rows=batch, inventory=n, cycle=cycle,
                          pattern=pattern, records=records, observed=expected,
                          review_count=report["last_review_count"], dirty_ids=dirty,
                          ingestion=ingestion, checkpoint=checkpoint, renewal=renewal,
                          before_flush=before_flush, after_flush=after_flush,
                          after_renewal=resources(db_path), coverage_qualified=False))
        finally:
            store.close()
        emit(dict(kind="closed", batch_rows=batch, inventory=n, resources=resources(db_path),
                  coverage_qualified=False))


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--inventory", type=int, default=250000)
    p.add_argument("--rounds", type=int, default=4)
    p.add_argument("--batch-rows", choices=(4096, 16384), type=int, required=True)
    a = p.parse_args()
    run(a.inventory, a.rounds, a.batch_rows,
        lambda row: print(json.dumps(row, sort_keys=True), flush=True))
