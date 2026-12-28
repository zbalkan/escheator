"""Contract tests for experimental accounting write paths."""
import tempfile
import unittest
from pathlib import Path

from escheator import Grant, Store
from write_variants import STRATEGIES, factory
from benchmark import run

GRANTS = {Grant("bench_t", f"target_{i}_t", "file", "read") for i in range(5)}


class FailOnce:
    def __init__(self, db):
        self.db = db

    def execute(self, sql, *args):
        if sql.startswith("UPDATE cycle_state SET remaining"):
            raise RuntimeError("injected failure")
        return self.db.execute(sql, *args)

    def __getattr__(self, name):
        return getattr(self.db, name)


def history(make, path):
    store = make(path)
    snapshots = []
    def capture(result):
        snapshots.append((result, store.summary(), store.pending(),
                          store.db.execute("SELECT id FROM last_review ORDER BY id").fetchall()))
    try:
        capture(store.initialise("one", GRANTS, 3, ("boot1", 1)))
        capture(store.commit([0, 0, 2, 999], minutes=1))
        capture(store.commit([2, 3], minutes=1, gap=True))
        before = store.summary(), store.pending()
        db = store.db
        store.db = FailOnce(db)
        try:
            try:
                store.commit([4], minutes=1)
            except RuntimeError as err:
                if str(err) != "injected failure":
                    raise
            else:
                raise AssertionError("injected failure did not occur")
        finally:
            store.db = db
        if before != (store.summary(), store.pending()):
            raise AssertionError("write survived rollback")
        store.close()
        store = make(path)
        capture(store.initialise("one", GRANTS, 3, ("boot2", 1)))
        capture(store.commit([3], minutes=2))
        capture(store.commit([1], minutes=1))
        capture(store.initialise("one", GRANTS, 3, ("boot2", 2)))
        capture(store.commit([1], minutes=1))
        capture(store.initialise("two", GRANTS, 3, ("boot2", 2)))
        capture(store.commit([4], minutes=3))
        return snapshots
    finally:
        store.close()


class WriteContracts(unittest.TestCase):
    def test_equivalent_history(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            expected = history(Store, root / "reference.duckdb")
            self.assertEqual(expected[1][1]["observed_count"], 2)
            self.assertEqual(expected[2][1]["observed_count"], 3)
            self.assertEqual(expected[4][1]["last_review_count"], 2)
            self.assertEqual(expected[6][1]["observed_count"], 0)
            self.assertEqual(expected[-1][1]["last_review_count"], 4)
            for strategy in STRATEGIES:
                with self.subTest(strategy=strategy):
                    self.assertEqual(history(factory(strategy), root / (strategy + ".duckdb")), expected)

    def test_real_batched_checkpoint_and_renewal(self):
        for strategy in STRATEGIES:
            with self.subTest(strategy=strategy):
                result = run(4100, 4100, "distinct", checkpoint_bytes=4 << 20,
                             store_factory=factory(strategy))
                self.assertEqual(result["observed"], 4100)
                self.assertEqual(result["review_count"], 0)
                self.assertEqual(result["checkpoint_count"], 1)


if __name__ == "__main__":
    unittest.main()
