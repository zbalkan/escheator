"""Qualification controller tests: entirely synthetic, no real host policy or kernel access."""
import copy
import hashlib
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import zipfile

import escheator
import qualify_live as q


def summary(retention=1, remaining=1, review=None, gaps=0, observed=0, reviewed=0, mode='live_audited_only', review_gaps=0):
    return {'cycle': {'version': 2, 'unit': 'minutes', 'generation': 'fixture', 'boot_digest': 'boot',
                      'policyload': 1, 'retention': retention, 'remaining': remaining,
                      'cycle': 2 if review else 1, 'gaps': gaps, 'review_cycle': review,
                      'review_gaps': review_gaps if review else None},
            'mode': mode, 'inventory_count': 3, 'observed_count': observed, 'pending_count': 3-observed,
            'last_review_count': reviewed, 'last_review_status': 'not_observed' if review else 'not_run',
            'coverage_qualified': False, 'dormant_confirmed': 0, 'automatic_remediation': False}


def phase(name, initial, target):
    final = copy.deepcopy(target)
    final['mode'] = 'live_stopped'
    final['cycle']['gaps'] += 1
    return {'phase': name, 'trigger': 'target_reached', 'initial': initial, 'target': target, 'final': final}


def fixtures(positive=True):
    reviewed = 2 if positive else 3
    observed = 1 if positive else 0
    return [phase('cycle_1m', summary(), summary(review=1, reviewed=reviewed)),
            phase('restart_before', summary(2, 2), summary(2, 1, observed=observed)),
            phase('restart_after', summary(2, 1, gaps=2, observed=observed), summary(2, 2, review=1, reviewed=reviewed, review_gaps=2))]


class QualificationTests(unittest.TestCase):
    def test_CTL10_required_control_probe_is_independent_gate(self):
        report = {'phases': fixtures(), 'control_required': True}
        self.assertFalse(q.control_pass(report))
        for phase in report['phases']:
            phase['control_ok'] = True
        self.assertTrue(q.control_pass(report))
        report['phases'][1]['control_ok'] = False
        self.assertFalse(q.control_pass(report))
        self.assertTrue(q.control_pass({'phases': fixtures()}))

    def test_complete_and_no_coverage_claim(self):
        result = q.evaluate(fixtures())
        self.assertTrue(result['accounting_pass'])
        self.assertTrue(result['positive_activity_observed'])
        self.assertEqual(result['status'], 'accounting_pass_with_activity')
        self.assertFalse(result['coverage_qualified'])
        self.assertFalse(result['dormancy_qualified'])

    def test_no_observations_is_not_qualification(self):
        result = q.evaluate(fixtures(False))
        self.assertTrue(result['accounting_pass'])
        self.assertFalse(result['positive_activity_observed'])
        self.assertEqual(result['status'], 'accounting_pass_no_positive_activity')

    def test_reject_reset_or_changed_generation_on_restart(self):
        for key, value in (('remaining', 2), ('generation', 'changed'), ('gaps', 0), ('boot_digest', 'rebooted')):
            with self.subTest(key=key):
                f = fixtures()
                f[2]['initial']['cycle'][key] = value
                self.assertFalse(q.evaluate(f)['accounting_pass'])

    def test_reject_incomplete_and_bad_summary(self):
        self.assertFalse(q.evaluate([])['accounting_pass'])
        for field, value in (('pending_count', 9), ('coverage_qualified', True), ('automatic_remediation', True)):
            f = fixtures()
            f[0]['target'][field] = value
            self.assertFalse(q.evaluate(f)['accounting_pass'])
        self.assertFalse(q.valid_summary({'cycle': {}}))
        f = fixtures()
        f[0]['target']['cycle'].pop('boot_digest')
        self.assertFalse(q.evaluate(f)['accounting_pass'])

    def test_reject_inconsistent_cycle_and_review(self):
        mutations = (
            ('cycle', 'cycle', 4), ('cycle', 'review_cycle', -1),
            ('cycle', 'review_gaps', -1), ('cycle', 'review_gaps', None),
            (None, 'dormant_confirmed', False),
        )
        for parent, key, value in mutations:
            with self.subTest(key=key, value=value):
                f = fixtures()
                t = f[0]['target']
                (t[parent] if parent else t)[key] = value
                self.assertFalse(q.evaluate(f)['accounting_pass'])
        initial = summary(review=None, reviewed=1)
        self.assertFalse(q.valid_summary(initial))

    def test_reject_identity_and_observation_drift_inside_phase(self):
        for phase_index, snapshot, parent, key, value in (
                (0, 'target', 'cycle', 'boot_digest', 'rebooted'),
                (0, 'final', 'cycle', 'policyload', 9),
                (0, 'initial', None, 'mode', 'live_interrupted'),
                (1, 'final', None, 'observed_count', 0),
                (2, 'target', None, 'last_review_count', 3)):
            with self.subTest(phase=phase_index, snapshot=snapshot, key=key):
                f = fixtures()
                t = f[phase_index][snapshot]
                (t[parent] if parent else t)[key] = value
                if key == 'observed_count':
                    t['pending_count'] = t['inventory_count'] - value
                if key == 'last_review_count':
                    f[phase_index]['final'][key] = value
                self.assertFalse(q.evaluate(f)['accounting_pass'])

    def test_reject_duplicate_and_unordered_phases(self):
        f = fixtures()
        for phases in (f + [f[-1]], [f[1], f[0], f[2]], f + [dict(f[-1], phase='other')]):
            with self.subTest(phases=[p['phase'] for p in phases]):
                self.assertFalse(q.evaluate(phases)['accounting_pass'])
        self.assertFalse(q.target(summary(2, 2, review=1), 'other'))

    def test_phase_watcher_stops_after_target(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)
            seen = threading.Event()
            original = q.snapshot
            def capture(p):
                s = original(p)
                if s and s['cycle']['review_cycle'] is None:
                    seen.set()
                return s
            def fake_live(cfg, directory):
                escheator.atomic_summary(directory/'summary.json', summary())
                self.assertTrue(seen.wait(3))
                s = summary(review=1, reviewed=2)
                escheator.atomic_summary(directory/'summary.json', s)
                deadline = time.monotonic() + 3
                while not escheator.STOP and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertTrue(escheator.STOP)
                s['mode'] = 'live_stopped'
                s['cycle']['gaps'] += 1
                escheator.atomic_summary(directory/'summary.json', s)
            with patch.object(escheator, 'live', side_effect=fake_live), patch.object(q, 'snapshot', side_effect=capture):
                result = q.run_phase(escheator.RetentionPolicy('1m', ('source_t',)), path, 'cycle_1m', 10, threading.Event())
            self.assertTrue(q.evaluate([result])['checks']['cycle_1m'])
            self.assertEqual(result['trigger'], 'target_reached')
        escheator.STOP = False

    def test_preflight_failure_still_generates_evidence(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            cfg = root/'config.toml'
            cfg.write_text('retention_period = "90d"\nsource_types = ["source_t"]\n')
            with patch.object(escheator, 'live', side_effect=RuntimeError('fixture preflight')):
                self.assertEqual(q.main(['--config', str(cfg), '--output-dir', str(root)]), 1)
            archives = list(root.glob('Escheator-Live-Qualification-*.zip'))
            self.assertEqual(len(archives), 1)
            with zipfile.ZipFile(archives[0]) as z:
                self.assertIsNone(z.testzip())
                raw = z.read('qualification.json')
                self.assertEqual(z.read('sha256.txt').decode(), hashlib.sha256(raw).hexdigest()+'  qualification.json\n')
                report = json.loads(raw)
            self.assertFalse(report['result']['accounting_pass'])
            self.assertEqual(report['phases'][0]['error_type'], 'RuntimeError')
            self.assertFalse(report['result']['coverage_qualified'])
        escheator.STOP = False


if __name__ == '__main__':
    unittest.main()
