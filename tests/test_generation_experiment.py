"""E06: durable cohort isolation across synthetic policy generations.

No running policy, kernel instrumentation, or enforcement changes.
"""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import escheator as app

A = app.Grant("source_t", "a_t", "file", "read")
B = app.Grant("source_t", "b_t", "file", "read")
C = app.Grant("source_t", "c_t", "file", "read")


class GenerationContracts(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "state.duckdb"

    def opened(self):
        from contextlib import closing
        return closing(app.Store(self.path))

    def assert_state(self, store, pending, remaining, review, gaps=None):
        summary = store.summary()
        self.assertEqual(set(store.pending()), set(pending))
        self.assertEqual(summary["cycle"]["remaining"], remaining)
        self.assertEqual({app.Grant(**g) for g in summary["last_review_sample"]}, set(review))
        self.assertEqual(summary["last_review_count"], len(review))
        if gaps is not None:
            self.assertEqual(summary["cycle"]["gaps"], gaps)
        self.assertFalse(summary["coverage_qualified"])
        self.assertFalse(summary["automatic_remediation"])

    def test_multi_epoch_restart_reload_rollback_and_reused_ids(self):
        with self.opened() as store:
            self.assertTrue(store.initialise("policy-a", {A, B}, 2, ("boot-a", 5)))
            ids = store.pending()
            self.assertFalse(store.commit([ids[A]], minutes=1))
            self.assert_state(store, {B}, 1, set(), 0)
        with self.opened() as store:
            self.assertFalse(store.initialise("policy-a", {A, B}, 2, ("boot-a", 5)))
            self.assert_state(store, {B}, 1, set(), 1)
            self.assertTrue(store.commit([], minutes=1))
            self.assert_state(store, {A, B}, 2, {B}, 0)
            self.assertFalse(store.commit([store.pending()[B]], minutes=1))
            self.assert_state(store, {A}, 1, {B}, 0)
        with self.opened() as store:
            self.assertFalse(store.initialise("policy-a", {A, B}, 2, ("boot-b", 1)))
            self.assert_state(store, {A}, 1, {B}, 1)
            # Same-boot reload with unchanged content is an invalidation boundary.
            self.assertTrue(store.initialise("policy-a", {A, B}, 2, ("boot-b", 2)))
            self.assert_state(store, {A, B}, 2, set(), 0)
            self.assertIsNone(store.state()["review_cycle"])
            self.assertTrue(store.commit([store.pending()[A]], minutes=2))
            self.assert_state(store, {A, B}, 2, {B}, 0)
            old_ids = store.pending()
            # New content changes grant identity even when compact integer IDs recur.
            self.assertTrue(store.initialise("policy-b", {B, C}, 2, ("boot-b", 3)))
            self.assertEqual(set(old_ids.values()), set(store.pending().values()))
            self.assert_state(store, {B, C}, 2, set(), 0)
            self.assertIsNone(store.state()["review_cycle"])
            self.assertTrue(store.commit([store.pending()[C]], minutes=2))
            self.assert_state(store, {B, C}, 2, {B}, 0)
        with self.opened() as store:
            # Returning to previously seen content starts a new cohort.
            self.assertTrue(store.initialise("policy-a", {A, B}, 2, ("boot-b", 4)))
            self.assert_state(store, {A, B}, 2, set(), 0)
            self.assertIsNone(store.state()["review_cycle"])
            self.assertEqual(store.state()["cycle"], 1)

    def test_mismatch_refused_without_mutating_previous_review(self):
        with self.opened() as store:
            store.initialise("policy-a", {A, B}, 2, ("boot-a", 1))
            store.commit([store.pending()[A]], minutes=2)
            store.commit([store.pending()[B]], minutes=1)
            before = store.summary()
            with self.assertRaisesRegex(ValueError, "inventory does not match"):
                store.initialise("policy-a", {A, C}, 2, ("boot-b", 1))
            self.assertEqual(store.summary(), before)
            self.assert_state(store, {A}, 1, {B}, 0)

    def test_policy_content_change_during_startup_aborts_before_database_or_collector(self):
        root = Path(self.temp.name)
        cfg = app.RetentionPolicy("2m", ("source_t",))
        guard = {"host": "host-a", "boot": "boot-a", "policyload": 1, "booleans": {}}
        with patch.object(app.os, "geteuid", return_value=0), \
             patch.object(app, "host_guard", return_value=guard), \
             patch.object(app, "collector_identity", return_value="collector-a"), \
             patch.object(app, "policy_digest", side_effect=["policy-a", "policy-b"]), \
             patch.object(app, "inventory", return_value={A, B}), \
             patch.object(app.subprocess, "Popen") as collector, \
             patch.object(app, "Store") as store:
            with self.assertRaisesRegex(RuntimeError, "policy changed while inventory was built"):
                app.live(cfg, root)
            store.assert_not_called()
            collector.assert_not_called()
        self.assertFalse((root / "escheator.duckdb").exists())


if __name__ == "__main__":
    unittest.main()
