"""Synthetic acceptance contracts for independently witnessed collector evidence.

No collector is loaded; these tests do not establish live coverage.
"""
import unittest
from escheator import Grant
from ci.collector_contract import Window, Witness, review as review_evidence

A = Grant('fixture_t', 'first_t', 'file', 'read')
B = Grant('fixture_t', 'second_t', 'file', 'read')
C = Grant('fixture_t', 'first_t', 'file', 'write')
D = Grant('fixture_t', 'fixture_t', 'tcp_socket', 'accept')
GENERATION = 'fixture-generation'
EXPECTED = [('ordinary_file', {A}), ('repeated_file', {A}),
            ('ordinary_socket', {D}), ('distinct_target', {B}),
            ('negative_control', set())]


def evidence():
    return [Window(name, tuple(grants), True, 0, 0, GENERATION, GENERATION)
            for name, grants in EXPECTED]


def witnesses():
    return [Witness(name, 'denied' if name == 'negative_control' else 'allowed',
                    True, True, True if name == 'repeated_file' else None)
            for name, _ in EXPECTED]


def review(expected, windows, generation, independent=None):
    return review_evidence(expected, windows, generation,
                           witnesses() if independent is None else independent)


class CollectorContractTests(unittest.TestCase):
    def assert_rejected(self, windows, reason, expected=EXPECTED):
        result = review(expected, windows, GENERATION)
        self.assertFalse(result['fixture_qualified'])
        self.assertFalse(result['coverage_qualified'])
        self.assertTrue(any(reason in failure for failure in result['failures']), result)

    def test_exact_fixture_sets_qualify_only_the_fixture(self):
        result = review(EXPECTED, evidence(), GENERATION)
        self.assertTrue(result['fixture_qualified'])
        self.assertFalse(result['coverage_qualified'])
        self.assertEqual(result['failures'], [])

    def test_repeated_observations_do_not_change_set_coverage(self):
        windows = evidence()
        windows[1] = windows[1]._replace(grants=(A, A, A))
        self.assertTrue(review(EXPECTED, windows, GENERATION)['fixture_qualified'])

    def test_missing_ordinary_or_repeated_activity_is_detected(self):
        for index in (0, 1, 2):
            windows = evidence()
            windows[index] = windows[index]._replace(grants=())
            with self.subTest(window=windows[index].name):
                self.assert_rejected(windows, 'missing')

    def test_every_identity_component_must_match(self):
        for wrong in (Grant('other_t', A.target_type, A.object_class, A.permission),
                      B, Grant(A.source_type, A.target_type, 'dir', A.permission), C):
            windows = evidence()
            windows[0] = windows[0]._replace(grants=(wrong,))
            with self.subTest(wrong=wrong):
                self.assert_rejected(windows, 'missing')
                self.assert_rejected(windows, 'unexpected')

    def test_negative_control_must_not_be_reported_as_granted(self):
        windows = evidence()
        windows[-1] = windows[-1]._replace(grants=(C,))
        self.assert_rejected(windows, 'unexpected')

    def test_unavailable_or_nonzero_health_does_not_qualify(self):
        for changes, reason in (({'ready': False}, 'readiness'), ({'ready': None}, 'readiness'),
                                ({'lost': 1}, 'loss'), ({'lost': None}, 'loss'),
                                ({'lost': False}, 'loss'), ({'invalid': 1}, 'invalid'),
                                ({'invalid': None}, 'invalid')):
            windows = evidence()
            windows[0] = windows[0]._replace(**changes)
            with self.subTest(changes=changes):
                self.assert_rejected(windows, reason)

    def test_changed_or_unknown_generation_is_rejected(self):
        for changes in ({'generation_after': 'new'}, {'generation_before': None},
                        {'generation_before': 'new', 'generation_after': 'new'}):
            windows = evidence()
            windows[0] = windows[0]._replace(**changes)
            with self.subTest(changes=changes):
                self.assert_rejected(windows, 'generation')

    def test_missing_extra_duplicate_or_reordered_windows_fail(self):
        windows = evidence()
        for bad in (windows[:-1], windows + windows[:1], windows[::-1],
                    windows[:1] + windows[:1] + windows[2:]):
            with self.subTest(bad=bad):
                self.assert_rejected(bad, 'windows')

    def test_independent_generation_cannot_be_absent(self):
        for generation in (None, '', False):
            windows = [w._replace(generation_before=generation, generation_after=generation)
                       for w in evidence()]
            result = review(EXPECTED, windows, generation)
            self.assertFalse(result['fixture_qualified'])
            self.assertTrue(any('generation' in f for f in result['failures']))

    def test_abbreviated_plan_cannot_qualify(self):
        self.assert_rejected(evidence()[:1], 'windows', EXPECTED[:1])

    def test_positive_window_cannot_be_redefined_as_empty(self):
        plan = list(EXPECTED)
        plan[0] = (plan[0][0], set())
        windows = evidence()
        windows[0] = windows[0]._replace(grants=())
        self.assert_rejected(windows, 'positive', plan)

    def test_negative_window_cannot_be_redefined_as_positive(self):
        plan = list(EXPECTED)
        plan[-1] = (plan[-1][0], {C})
        windows = evidence()
        windows[-1] = windows[-1]._replace(grants=(C,))
        self.assert_rejected(windows, 'negative', plan)

    def test_witness_must_confirm_workload_outcome_and_readiness(self):
        for index, changes, reason in (
                (0, {'completed': False}, 'workload'),
                (0, {'outcome': 'denied'}, 'workload'),
                (4, {'outcome': None}, 'workload'),
                (4, {'outcome': 'allowed'}, 'workload'),
                (1, {'cache_verified': None}, 'cache'),
                (0, {'readiness_verified': False}, 'readiness')):
            independent = witnesses()
            independent[index] = independent[index]._replace(**changes)
            with self.subTest(changes=changes):
                result = review(EXPECTED, evidence(), GENERATION, independent)
                self.assertFalse(result['fixture_qualified'])
                self.assertTrue(any(reason in f for f in result['failures']), result)
        for independent in ([], witnesses()[:-1], witnesses()[::-1]):
            with self.subTest(independent=independent):
                result = review(EXPECTED, evidence(), GENERATION, independent)
                self.assertFalse(result['fixture_qualified'])
                self.assertTrue(any('witness' in f for f in result['failures']), result)

    def test_silence_is_not_positive_evidence(self):
        expected = [('negative_control', set())]
        self.assert_rejected(evidence()[-1:], 'positive', expected)


if __name__ == '__main__':
    unittest.main()
