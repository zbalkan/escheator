import unittest

from review import review

VALID = """E02_PROBE inode selected
E02_PROBE avc selected
E02_PROBE noaudit unavailable
E02_READY
E02_WORKLOAD cold=1 warm=64
E02_END
@cold_inode: 1
@warm_inode: 64
@cold_avc: 1
E02_ENFORCING
"""


class EvidenceContract(unittest.TestCase):
    def test_selected_zero_is_distinct_from_unavailable(self):
        result = review(VALID)
        self.assertEqual(result["calls"]["warm"]["avc"], 0)
        self.assertIsNone(result["calls"]["warm"]["noaudit"])
        self.assertFalse(result["coverage_qualified"])

    def test_reject_incomplete_observation(self):
        for marker in ("E02_READY", "E02_END", "E02_ENFORCING", "E02_WORKLOAD cold=1 warm=64",
                       "@warm_inode: 64", "E02_PROBE avc selected"):
            with self.subTest(marker=marker), self.assertRaises(ValueError):
                review(VALID.replace(marker, ""))

    def test_reject_loss_duplicates_and_unavailable_counts(self):
        for extra in ("Lost 1 events", "@warm_inode: 64", "@warm_noaudit: 1", "ERROR: attach failed"):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                review(VALID + extra + "\n")


if __name__ == "__main__":
    unittest.main()
