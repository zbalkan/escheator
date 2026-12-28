"""E11: repeated cohorts must remain independent under both write limits."""
import unittest
from sustained_benchmark import run


class SustainedContracts(unittest.TestCase):
    def test_repeated_full_and_partial_cohorts(self):
        for batch in (4096, 16384):
            with self.subTest(batch=batch):
                rows = []
                run(41, 2, batch, rows.append)
                self.assertEqual([r["kind"] for r in rows], ["initial"]+["cycle"]*6+["closed"])
                cycles = rows[1:-1]
                self.assertEqual([r["observed"] for r in cycles], [1,20,41]*2)
                self.assertEqual([r["review_count"] for r in cycles], [40,21,0]*2)
                self.assertEqual([r["cycle"] for r in cycles], list(range(1,7)))
                self.assertTrue(all(not r["coverage_qualified"] for r in rows))
                self.assertTrue(all(r["dirty_ids"] == r["observed"] for r in cycles))
