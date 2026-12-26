"""Offline qualification using the distro's installed binary SELinux policy.

The only seam is the file loader; the real distro SETools parser, rule query,
conditional evaluation and type expansion run normally. No policy is loaded.
"""
import os
from pathlib import Path
import subprocess
import time
import unittest
from unittest.mock import patch

from escheator import Grant, RetentionPolicy, inventory

POLICY = os.environ.get("ESCHEATOR_TEST_POLICY")


@unittest.skipUnless(POLICY, "Set ESCHEATOR_TEST_POLICY to a packaged binary policy")
class PackagedPolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import setools
        cls.setools = setools
        cls.policy_path = Path(POLICY)
        if not cls.policy_path.is_file():
            raise AssertionError("configured policy fixture does not exist")
        cls.policy = setools.SELinuxPolicy(str(cls.policy_path))
        cls.booleans = {str(b): bool(b.state) for b in cls.policy.bools()}
        cls.cfg = RetentionPolicy("90d", ("sshd_t",), max_grants=250000)

    def reference_inventory(self, sources):
        # Separate source-filtered SETools queries, without the implementation's cache.
        expected = set()
        for source in sources:
            query = self.setools.TERuleQuery(self.policy, ruletype=["allow"],
                                           source=source, source_indirect=True)
            for rule in query.results():
                if rule.extended or not rule.enabled(**self.booleans):
                    continue
                if source not in {str(s) for s in rule.source.expand()}:
                    continue
                for target in rule.target.expand():
                    for perm in rule.perms:
                        expected.add(Grant(source, str(target), str(rule.tclass), str(perm)))
        return expected

    def test_real_inventory_matches_source_filtered_query(self):
        started = time.perf_counter()
        with patch.object(self.setools, "SELinuxPolicy", return_value=self.policy):
            actual = inventory(self.cfg, self.booleans)
        print("scoped inventory elapsed seconds:", round(time.perf_counter() - started, 3))
        expected = self.reference_inventory(self.cfg.source_types)
        self.assertTrue(actual, "the scoped inventory must not be empty")
        self.assertEqual(actual, expected)
        self.assertLessEqual(len(actual), self.cfg.max_grants)
        # Compare an actual positive ordinary grant with the independent CLI
        # invocation (which shares the SETools parser, not a fully independent engine).
        chosen = next((g for g in sorted(actual)
                       if g.object_class == "file" and g.permission == "read"), None)
        self.assertIsNotNone(chosen)
        result = subprocess.run(["sesearch", "--allow", "-s", chosen.source_type,
                                 "-t", chosen.target_type, "-c", chosen.object_class,
                                 "-p", chosen.permission, str(self.policy_path)],
                                capture_output=True, text=True, check=True, timeout=60)
        self.assertIn("allow ", result.stdout)
        print("packaged policy scoped grant count:", len(actual))

    def test_multiple_source_types_match_independent_queries(self):
        cfg = RetentionPolicy("90d", ("sshd_t", "auditd_t"), max_grants=250000)
        with patch.object(self.setools, "SELinuxPolicy", return_value=self.policy):
            actual = inventory(cfg, self.booleans)
        self.assertEqual(actual, self.reference_inventory(cfg.source_types))
        self.assertEqual({g.source_type for g in actual}, set(cfg.source_types))

    def test_unknown_scope_rejected(self):
        with patch.object(self.setools, "SELinuxPolicy", return_value=self.policy):
            with self.assertRaisesRegex(ValueError, "concrete policy types"):
                inventory(RetentionPolicy("90d", ("escheator_nonexistent_fixture_type_t",)),
                          self.booleans)

    def test_missing_runtime_boolean_rejected(self):
        self.assertTrue(self.booleans, "targeted policy fixture should contain Booleans")
        incomplete = dict(self.booleans)
        incomplete.pop(next(iter(incomplete)))
        with patch.object(self.setools, "SELinuxPolicy", return_value=self.policy):
            with self.assertRaisesRegex(ValueError, "missing runtime Boolean"):
                inventory(self.cfg, incomplete)


if __name__ == "__main__":
    unittest.main()
