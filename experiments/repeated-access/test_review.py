import unittest
from review import review

VALID = """E03_PROBE inode selected
E03_PROBE avc selected
E03_PROBE file selected
E03_READY
E03_WORKLOAD open_read=64 reuse_read=64
E03_END
@open_inode: 256
@open_avc: 192
@open_file: 64
@reuse_file: 64
E03_ENFORCING
"""

class EvidenceContract(unittest.TestCase):
    def test_complete_comparison_is_not_coverage(self):
        result = review(VALID)
        self.assertEqual(result["successful_operations"], {"open": 64, "reuse": 64})
        self.assertEqual(result["calls"]["reuse"]["avc"], 0)
        self.assertEqual(result["calls"]["reuse"]["file"], 64)
        self.assertFalse(result["coverage_qualified"])
        self.assertFalse(result["cache_hit_proven"])

    def test_missing_or_unavailable_probe_is_not_zero(self):
        for marker in ("E03_PROBE file selected", "E03_PROBE avc selected", "E03_PROBE inode selected"):
            with self.subTest(marker=marker), self.assertRaises(ValueError):
                review(VALID.replace(marker, marker.replace("selected", "unavailable")))

    def test_missing_witness_or_marker(self):
        for marker in ("@open_file: 64", "@reuse_file: 64", "@open_inode: 256", "E03_READY",
                       "E03_END", "E03_ENFORCING", "E03_WORKLOAD open_read=64 reuse_read=64"):
            with self.subTest(marker=marker), self.assertRaises(ValueError):
                review(VALID.replace(marker, ""))

    def test_reject_loss_duplicates_and_unexpected_counters(self):
        for extra in ("Lost 1 events", "ERROR: attach failed", "@reuse_file: 64",
                      "@other_file: 12", "E03_PROBE file selected"):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                review(VALID + extra + "\n")

    def test_no_assumption_about_avc_counts(self):
        result = review(VALID + "@reuse_avc: 128\n")
        self.assertEqual(result["calls"]["reuse"]["avc"], 128)
        self.assertFalse(result["cache_hit_proven"])

if __name__ == "__main__":
    unittest.main()
