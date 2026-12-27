"""Verification of the independent CI evidence reader and failure diagnostics."""
import contextlib
import copy
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from ci.report_qualification import load_archive, main, review
from qualify_live import evaluate, write_evidence
from tests.test_qualify_live import fixtures


def report(phases):
    return {'format_version': 1, 'phases': phases, 'result': evaluate(phases), 'cancelled': False}


class EvidenceReviewTests(unittest.TestCase):
    def test_verified_success_and_archive_digest(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)
            expected = report(fixtures())
            archive = write_evidence(expected, path)
            self.assertEqual(load_archive(archive), expected)
            out = io.StringIO()
            with patch.dict("os.environ", {"GITHUB_STEP_SUMMARY": ""}), contextlib.redirect_stdout(out):
                self.assertEqual(main([d]), 0)
            self.assertIn('SHA-256 verified', out.getvalue())
            self.assertIn('RESULT positive_activity_observed: True', out.getvalue())

    def test_restart_and_missing_activity_are_independent_failures(self):
        phases = fixtures(False)
        phases[1]['final']['metadata'] = {'collector_identity_sha256': 'before'}
        phases[2]['initial']['metadata'] = {'collector_identity_sha256': 'after'}
        phases[2]['initial']['cycle']['generation'] = 'changed'
        ok, lines, result = review(report(phases))
        self.assertFalse(ok)
        self.assertFalse(result['checks']['restart_continuity'])
        self.assertFalse(result['positive_activity_observed'])
        self.assertTrue(any('RESTART CHANGE collector_identity_sha256' in s for s in lines))
        self.assertTrue(any('positive grants in completed review: 0' in s for s in lines))

    def test_tampered_archive_and_inconsistent_verdict_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / 'tampered.zip'
            with zipfile.ZipFile(path, 'w') as archive:
                archive.writestr('qualification.json', json.dumps(report(fixtures())))
                archive.writestr('sha256.txt', 'wrong')
            with self.assertRaisesRegex(ValueError, 'SHA-256 mismatch'):
                load_archive(path)
        inconsistent = copy.deepcopy(report(fixtures()))
        inconsistent['result']['accounting_pass'] = False
        with self.assertRaisesRegex(ValueError, 'differs from independent evaluation'):
            review(inconsistent)

    def test_missing_archive_is_visible_failure(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / '01-image.log').write_text('fixture')
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(main([d]), 1)
            self.assertIn('01-image.log', out.getvalue())
            self.assertIn('expected one qualification archive, found 0', out.getvalue())



class IndependentAuditTests(unittest.TestCase):
    def test_only_matching_successful_fresh_fixture_is_witness(self):
        import tempfile
        from pathlib import Path
        from ci.audit_evidence import summarize, witnessed
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / 'audit.log'
            self.assertFalse(witnessed(summarize(path, 100)))
            def row(when, decision, source, target, klass, perm):
                return (f'type=AVC msg=audit({when}.1:1): avc: {decision} {{ {perm} }} '
                        f'scontext=system_u:system_r:{source}:s0 '
                        f'tcontext=system_u:object_r:{target}:s0 tclass={klass}\n')
            path.write_text(row(99,'granted','sshd_t','sshd_t','tcp_socket','accept') +
                            row(100,'denied','sshd_t','sshd_t','tcp_socket','accept') +
                            row(100,'granted','other_t','sshd_t','tcp_socket','accept') +
                            row(100,'granted','sshd_t','sshd_t','file','accept'))
            result = summarize(path, 100)
            self.assertEqual(result['matching_denied_accept'], 1)
            self.assertFalse(witnessed(result))
            with path.open('a') as f:
                f.write(row(101,'granted','sshd_t','sshd_t','tcp_socket','accept'))
                f.write(row(101,'granted','sshd_t','ssh_home_t','file','read'))
            result = summarize(path, 100)
            self.assertEqual(result['matching_granted_accept'], 1)
            self.assertEqual(result['matching_granted_read'], 1)
            self.assertTrue(witnessed(result))

if __name__ == '__main__':
    unittest.main()
