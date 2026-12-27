import unittest
from review import review

VALID = """E04_PREOPENED
E04_ALL_WITNESSED
E04_RELEASED
E04_WORKLOAD old_read=64 fresh_read=64
E04_WITNESS inode
E04_WITNESS avc
E04_WITNESS file
E04_END
@old_file: 64
@fresh_file: 64
@fresh_inode: 256
@fresh_avc: 64
E04_ENFORCING
"""

class EvidenceContract(unittest.TestCase):
    def test_scoped_positive_and_negative_controls(self):
        r = review(VALID)
        self.assertEqual(r["successful_reads"], {"old": 64, "fresh": 64})
        self.assertEqual(r["calls"]["old"]["avc"], 0)
        self.assertEqual(r["calls"]["fresh"]["avc"], 64)
        self.assertFalse(r["coverage_qualified"])
        self.assertFalse(r["dormancy_proven"])

    def test_all_witnesses_required(self):
        for marker in ("E04_PREOPENED", "E04_ALL_WITNESSED", "E04_RELEASED",
                       "E04_WORKLOAD old_read=64 fresh_read=64", "E04_WITNESS inode",
                       "E04_WITNESS avc", "E04_WITNESS file", "E04_END",
                       "E04_ENFORCING", "@old_file: 64", "@fresh_file: 64",
                       "@fresh_inode: 256", "@fresh_avc: 64"):
            with self.subTest(marker=marker), self.assertRaises(ValueError):
                review(VALID.replace(marker, ""))

    def test_no_assumption_old_path_is_silent(self):
        r = review(VALID + "@old_avc: 64\n")
        self.assertEqual(r["calls"]["old"]["avc"], 64)
        self.assertFalse(r["coverage_qualified"])

    def test_reject_out_of_order(self):
        with self.assertRaises(ValueError):
            review(VALID.replace("E04_PREOPENED\nE04_ALL_WITNESSED",
                                 "E04_ALL_WITNESSED\nE04_PREOPENED"))

    def test_reject_loss_and_duplicate_or_unknown_counts(self):
        for extra in ("Lost 1 events", "ERROR: attach failed", "@old_file: 64",
                      "@other_file: 12", "E04_WITNESS file"):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                review(VALID + extra + "\n")

if __name__ == "__main__":
    unittest.main()
