import unittest
from benchmark import event, target_index, percentile, expected_observed, run


class BenchmarkContracts(unittest.TestCase):
    def test_workload_cardinality(self):
        for size in (1, 7, 100):
            for count in (1, 3, 110):
                for pattern in ("hot", "distinct"):
                    with self.subTest(size=size, count=count, pattern=pattern):
                        ids = {target_index(i, size, pattern) for i in range(count)}
                        self.assertEqual(len(ids), expected_observed(size, count, pattern))
        self.assertIn("bench_3_t", event(3)["tcontext"])

    def test_percentile_nearest_rank(self):
        self.assertEqual(percentile([4, 1, 3, 2], 0.5), 2)
        self.assertEqual(percentile([4, 1, 3, 2], 0.95), 4)
        self.assertIsNone(percentile([], 0.95))

    def test_small_real_accounting(self):
        for pattern, expected in (("hot", 1), ("distinct", 23)):
            with self.subTest(pattern=pattern):
                r = run(23, 50, pattern, checkpoint_bytes=2048)
                self.assertEqual(r["expected_observed"], expected)
                self.assertEqual(r["observed"], expected)
                self.assertEqual(r["received"], 50)
                self.assertEqual(r["review_count"], 23 - expected)
                self.assertFalse(r["coverage_qualified"])
                self.assertGreater(r["peak_rss_kib"], 0)


if __name__ == "__main__":
    unittest.main()
