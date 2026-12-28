"""E10: checkpoint sizing must not change accounting or atomicity."""
import tempfile
import unittest
from pathlib import Path

from benchmark import run, grant
from test_write_variants import FailOnce, history
from escheator import Store

from batch_benchmark import BATCHES, CHECKPOINTS, staged


class BatchContracts(unittest.TestCase):
    def test_exact_identity_at_batch_boundaries_and_rollback(self):
        for batch in BATCHES:
            with self.subTest(batch=batch), tempfile.TemporaryDirectory() as d:
                store = staged(batch)(Path(d) / "case.duckdb")
                try:
                    grants = {grant(i) for i in range(batch + 2)}
                    store.initialise("one", grants, 2)
                    ids = list(range(batch + 1)) + [0, batch + 1]
                    # Two or more native batches are written before the injected failure.
                    db = store.db
                    store.db = FailOnce(db)
                    try:
                        with self.assertRaisesRegex(RuntimeError, "injected failure"):
                            store.commit(ids, minutes=1)
                    finally:
                        store.db = db
                    self.assertEqual(store.summary()["observed_count"], 0)
                    self.assertEqual(store.state()["remaining"], 2)
                    self.assertEqual(set(store.pending().values()), set(range(batch + 2)))
                    store.commit(ids[:-1], minutes=1)
                    self.assertEqual(set(store.pending().values()), {batch + 1})
                    self.assertEqual(store.summary()["observed_count"], batch + 1)
                    self.assertTrue(store.commit([], minutes=1))
                    self.assertEqual(store.db.execute("SELECT id FROM last_review").fetchall(), [(batch + 1,)])
                    self.assertEqual(set(store.pending()), grants)
                finally:
                    store.close()

    def test_all_checkpoint_sizes_preserve_observations(self):
        for limit in CHECKPOINTS:
            with self.subTest(limit=limit):
                result = run(6000, 6000, "distinct", checkpoint_bytes=limit,
                             store_factory=staged(1024))
                self.assertEqual(result["observed"], 6000)
                self.assertEqual(result["review_count"], 0)
                self.assertGreater(result["peak_dirty_ids"], 0)
                self.assertLessEqual(result["peak_dirty_ids"], 6000)

    def test_history_at_all_batch_sizes(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            expected = history(Store, root / "reference.duckdb")
            for batch in BATCHES:
                with self.subTest(batch=batch):
                    self.assertEqual(history(staged(batch), root / f"{batch}.duckdb"), expected)
