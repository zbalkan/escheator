"""Executable contracts for the read-only, cohort-based Escheator PoC.

The reference evaluator knows sets, not row IDs, SQL, decoding or Tracker internals.
It checks the documented observable semantics rather than reproducing the algorithm.
"""
import random
import unittest
from unittest.mock import patch

from escheator import Grant, Store, Tracker

READ = Grant('source_t', 'data_t', 'file', 'read')
WRITE = Grant('source_t', 'data_t', 'file', 'write')
OTHER_SOURCE = Grant('other_t', 'data_t', 'file', 'read')
OTHER_TARGET = Grant('source_t', 'other_t', 'file', 'read')
OTHER_CLASS = Grant('source_t', 'data_t', 'dir', 'read')
INVENTORY = {READ, WRITE, OTHER_SOURCE, OTHER_TARGET, OTHER_CLASS}


def record(grant=READ, **changes):
    return dict(result=0, denied=0, requested=1, audited=1,
                requested_unknown=0, denied_unknown=0, audited_unknown=0,
                requested_perms=[grant.permission], audited_perms=[grant.permission],
                scontext=f'u:r:{grant.source_type}:s0',
                tcontext=f'u:r:{grant.target_type}:s0', tclass=grant.object_class) | changes


# Expected authorisation evidence is specified independently of positive_grants().
CASES = (
    (record(), {READ}, False),
    (record(WRITE), {WRITE}, False),
    (record(OTHER_SOURCE), {OTHER_SOURCE}, False),
    (record(OTHER_TARGET), {OTHER_TARGET}, False),
    (record(OTHER_CLASS), {OTHER_CLASS}, False),
    (record(requested=3, requested_perms=['read', 'write']), {READ}, False),
    (record(requested=3, audited=3, requested_perms=['read', 'write'],
            audited_perms=['read', 'write']), {READ, WRITE}, False),
    (record(result=-13, denied=1), set(), False),
    (record(result=0, denied=1), set(), False),  # permissive-only decision
    (record(audited_unknown=1), set(), True),
    (record(audited=3), set(), True),
    (record(Grant('untracked_t', 'data_t', 'file', 'read')), set(), False),
)


class CohortReference:
    def __init__(self, inventory, retention):
        self.inventory = frozenset(inventory)
        self.retention = retention
        self.remaining = retention
        self.active = set()
        self.review = None
        self.completed = 0
        self.gaps = 0
        self.review_gaps = None

    def checkpoint(self, authorised, minutes, gap):
        self.active |= authorised & self.inventory
        if gap:
            self.gaps += 1
            return False
        self.remaining -= minutes
        if self.remaining > 0:
            return False
        self.review = self.inventory - self.active
        self.review_gaps = self.gaps
        self.completed += 1
        self.active.clear()
        self.remaining = self.retention
        self.gaps = 0
        return True


class CohortContractTests(unittest.TestCase):
    def make_store(self, grants=INVENTORY, retention=3):
        # A real in-memory DuckDB, not a mock of SQL or transaction semantics.
        store = Store(':memory:')
        self.addCleanup(store.close)
        store.initialise('spec-fixture', set(grants), retention)
        return store

    def assert_contract(self, store, tracker, model):
        report = store.summary()
        self.assertEqual(set(tracker.pending), model.inventory - model.active)
        self.assertEqual(set(store.pending()), model.inventory - model.active)
        self.assertEqual(report['inventory_count'], len(model.inventory))
        self.assertEqual(report['observed_count'], len(model.active))
        self.assertEqual(report['pending_count'], len(model.inventory - model.active))
        self.assertEqual(report['last_review_count'], len(model.review or ()))
        self.assertEqual(report['last_review_sample'], [g._asdict() for g in sorted(model.review or ())[:100]])
        self.assertEqual(report['last_review_status'], 'not_run' if model.review is None else 'not_observed')
        cycle = report['cycle']
        self.assertEqual(cycle['remaining'], model.remaining)
        self.assertEqual(cycle['retention'], model.retention)
        self.assertEqual(cycle['cycle'], model.completed + 1)
        self.assertEqual(cycle['review_cycle'], model.completed or None)
        self.assertEqual(cycle['gaps'], model.gaps)
        self.assertEqual(cycle['review_gaps'], model.review_gaps)
        self.assertEqual(cycle['unit'], 'minutes')
        self.assertIs(report['coverage_qualified'], False)
        self.assertIs(report['automatic_remediation'], False)
        self.assertEqual(report['dormant_confirmed'], 0)

    def test_FR05_FR06_grant_identity_and_positive_evidence(self):
        store = self.make_store()
        for index, (raw, expected, invalid) in enumerate(CASES):
            with self.subTest(raw=raw):
                store.initialise('individual-' + str(index), INVENTORY, 1)
                model = CohortReference(INVENTORY, 1)
                tracker = Tracker(store)
                tracker.activity(raw)
                self.assertEqual(tracker.health['invalid_events'], int(invalid))
                self.assertEqual(set(tracker.pending), INVENTORY - expected)
                self.assertEqual(tracker.flush(minutes=1), model.checkpoint(expected, 1, False))
                self.assert_contract(store, tracker, model)

    def test_Q06_reference_agreement_across_cycles_and_gaps(self):
        for seed in (17, 137, 701):
            with self.subTest(seed=seed):
                rng = random.Random(seed)
                retention = rng.choice((1, 3, 5))
                store = self.make_store(retention=retention)
                tracker = Tracker(store)
                model = CohortReference(INVENTORY, retention)
                for step in range(60):
                    with self.subTest(step=step):
                        authorised = set()
                        invalid = False
                        for _ in range(rng.randrange(9)):
                            raw, expected, bad = rng.choice(CASES)
                            tracker.activity(raw)
                            authorised |= expected
                            invalid |= bad
                        minutes = rng.randrange(2 * retention + 1)
                        gap = invalid or rng.randrange(5) == 0
                        self.assertEqual(tracker.flush(minutes=minutes, gap=gap),
                                         model.checkpoint(authorised, minutes, gap))
                        self.assert_contract(store, tracker, model)

    def test_FR05_NFR02_duplicate_activity_is_bounded(self):
        store = self.make_store()
        tracker = Tracker(store)
        with patch.object(store, 'commit', wraps=store.commit) as commit:
            for _ in range(5000):
                tracker.activity(record())
            commit.assert_not_called()
            self.assertEqual(store.summary()['observed_count'], 0)
            tracker.flush()
            commit.assert_called_once()
            self.assertEqual(tracker.health['first_observations'], 1)
            self.assertEqual(store.summary()['observed_count'], 1)
            self.assertEqual(set(store.pending()), INVENTORY - {READ})

    def test_FR08_review_retains_all_candidates_but_bounds_sample(self):
        grants = {Grant('source_t', f'data_{i}_t', 'file', 'read') for i in range(257)}
        store = self.make_store(grants, 1)
        model = CohortReference(grants, 1)
        tracker = Tracker(store)
        tracker.flush(minutes=1)
        model.checkpoint(set(), 1, False)
        self.assert_contract(store, tracker, model)
        self.assertEqual(len(store.summary()['last_review_sample']), 100)
        # A later cycle replaces, rather than accumulates, the old review.
        for grant in sorted(grants):
            tracker.activity(record(grant))
        tracker.flush(minutes=1)
        model.checkpoint(grants, 1, False)
        self.assert_contract(store, tracker, model)

    def test_Q08_checkpoint_failure_rolls_back_observations_and_review(self):
        store = self.make_store(retention=1)
        tracker = Tracker(store)
        tracker.activity(record())
        before = store.summary()
        real_db = store.db

        class FailingReview:
            def __getattr__(self, key):
                return getattr(real_db, key)

            def execute(self, sql, *args):
                # A single injected failure after the real observed-row update.
                if sql.startswith('INSERT INTO last_review '):
                    raise RuntimeError('fixture review write failure')
                return real_db.execute(sql, *args)

        with patch.object(store, 'db', FailingReview()):
            with self.assertRaisesRegex(RuntimeError, 'fixture review write failure'):
                tracker.flush(minutes=1)
        self.assertEqual(store.summary(), before)
        self.assertEqual(set(store.pending()), INVENTORY)
        # The staged positive survives the unsuccessful flush; a retry is atomic.
        model = CohortReference(INVENTORY, 1)
        self.assertTrue(tracker.flush(minutes=1))
        model.checkpoint({READ}, 1, False)
        self.assert_contract(store, tracker, model)


if __name__ == '__main__':
    unittest.main()
