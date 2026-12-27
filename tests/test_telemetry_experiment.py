"""Executable specification: controlled audited/non-audited observation experiment."""
import unittest
from tests.test_escheator import event


class TelemetryExperimentTests(unittest.TestCase):
    def test_guest_stage_timeout_contract(self):
        import os
        import subprocess
        import tempfile
        from pathlib import Path
        script = Path(__file__).resolve().parents[1] / 'ci/vm-guest-step.sh'
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            vm = root / 'escheator-live-vm'
            vm.mkdir()
            (vm / 'qemu.pid').write_text(str(os.getpid()) + '\n')
            ssh = root / 'ssh'
            ssh.write_text('#!/bin/bash\nprintf "%s\\n" "$@"\nexit "$FAKE_SSH_EXIT"\n')
            ssh.chmod(0o700)
            env = dict(os.environ, RUNNER_TEMP=d, GITHUB_WORKSPACE=d,
                       PATH=d + os.pathsep + os.environ['PATH'])
            for code in (0, 124, 1):
                with self.subTest(code=code):
                    run = subprocess.run(['bash', str(script), 'telemetry'],
                                         env=dict(env, FAKE_SSH_EXIT=str(code)),
                                         capture_output=True, text=True, timeout=10)
                    self.assertEqual(run.returncode, code)
                    self.assertIn('timeout 900 sudo bash guest/telemetry.sh', run.stdout)
                    self.assertIn('timeout=900s', run.stdout)
                    self.assertEqual('COMPLETE 11b-telemetry-experiment' in run.stdout, code == 0)
                    if code == 124:
                        self.assertIn('timed out after 900s', run.stdout)
                    elif code:
                        self.assertIn('exit 1', run.stdout)

    def test_exact_independent_witness(self):
        from ci.telemetry_experiment import audit_accept
        row = (b'type=AVC msg=audit(1.0:1): avc: granted { accept } '
               b'scontext=system_u:system_r:sshd_t:s0 tcontext=system_u:system_r:sshd_t:s0 tclass=tcp_socket\n')
        self.assertTrue(audit_accept(row))
        for invalid in (row.replace(b'granted', b'denied'), row.replace(b'{ accept }', b'{ read }'),
                        row.replace(b'tclass=tcp_socket', b'tclass=file'), row.replace(b' :', b' ' ).replace(b':sshd_t:', b':other_t:', 1),
                        row.replace(b'type=AVC', b'type=SYSCALL')):
            self.assertFalse(audit_accept(invalid))

    def test_collector_requires_positive_and_exact_grant(self):
        from ci.telemetry_experiment import gadget_accept
        raw = event(scontext='system_u:system_r:sshd_t:s0', tcontext='system_u:system_r:sshd_t:s0',
                    tclass='tcp_socket', requested=1, audited=1, requested_perms='accept', audited_perms='accept')
        self.assertTrue(gadget_accept(raw))
        self.assertFalse(gadget_accept(dict(raw, denied=1)))
        self.assertFalse(gadget_accept(dict(raw, tclass='file')))
        with self.assertRaises(ValueError):
            gadget_accept(dict(raw, audited_unknown=1))

    def test_audit_window_integrity(self):
        import tempfile
        from pathlib import Path
        from ci.telemetry_experiment import audit_mark, audit_since
        row = b'type=AVC msg=audit(1.0:1): avc: granted { accept } scontext=u:r:sshd_t:s0 tcontext=u:r:sshd_t:s0 tclass=tcp_socket\n'
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/'audit.log'; path.write_bytes(row)
            mark = audit_mark(path)
            with path.open('ab') as f: f.write(row * 2)
            self.assertEqual(audit_since(path, mark), 2)
            path.rename(Path(d)/'rotated.log'); path.write_bytes(row*3)
            with self.assertRaises(ValueError): audit_since(path, mark)

    @staticmethod
    def window(name, audit, gadget, *, successful=12, invalid=0, policy_verified=True):
        return {'name': name, 'attempted': 12, 'successful': successful, 'audit_accept': audit,
                'gadget_accept': gadget, 'invalid': invalid, 'policy_verified': policy_verified,
                'audit_lost_delta': 0}

    def test_independent_audit_loss_is_required_even_if_policy_verified(self):
        from ci.telemetry_experiment import evaluate
        w = self.window
        for loss in (1, -1, None, False, '0', 0.0):
            with self.subTest(loss=loss):
                rows = [w('audited_before',12,12),w('ordinary',0,0),w('audited_after',12,12)]
                rows[1]['audit_lost_delta'] = loss
                self.assertFalse(evaluate(rows)['experiment_valid'])
        rows = [w('audited_before',12,12),w('ordinary',0,0),w('audited_after',12,12)]
        del rows[1]['audit_lost_delta']
        self.assertFalse(evaluate(rows)['experiment_valid'])

    def test_distinguish_audit_visibility_and_delivery(self):
        from ci.telemetry_experiment import evaluate
        w = self.window
        result = evaluate([w('audited_before',12,12),w('ordinary',0,0),w('audited_after',12,12)])
        self.assertTrue(result['experiment_valid'])
        self.assertTrue(result['audited_delivery_matches'])
        self.assertTrue(result['ordinary_activity_unobserved'])
        self.assertFalse(result['coverage_qualified'])
        loss = evaluate([w('audited_before',12,7),w('ordinary',0,0),w('audited_after',12,12)])
        self.assertTrue(loss['experiment_valid'])
        self.assertFalse(loss['audited_delivery_matches'])
        self.assertFalse(loss['coverage_qualified'])

    def test_independent_review_recalculates_stored_result(self):
        import json
        import tempfile
        from pathlib import Path
        from ci.telemetry_experiment import evaluate, review_log
        w = self.window
        windows = [w('audited_before',12,12),w('ordinary',0,0),w('audited_after',12,12)]
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/'experiment.log'
            rows = [json.dumps({'telemetry_window': row}) for row in windows]
            result = evaluate(windows)
            path.write_text('START test\n'+'\n'.join(rows+[json.dumps({'telemetry_result': result})])+'\n')
            self.assertEqual(review_log(path), result)
            result['coverage_qualified'] = True
            path.write_text('\n'.join(rows+[json.dumps({'telemetry_result': result})])+'\n')
            with self.assertRaises(ValueError): review_log(path)

    def test_incomplete_or_confounded_windows_never_qualify(self):
        from ci.telemetry_experiment import evaluate
        w = self.window
        good = [w('audited_before',12,12),w('ordinary',0,0),w('audited_after',12,12)]
        for bad in (good[:2], [good[0],w('ordinary',0,0,successful=11),good[2]],
                    [good[0],w('ordinary',0,0,policy_verified=False),good[2]],
                    [good[0],w('ordinary',0,0,invalid=1),good[2]],
                    [w('audited_before',13,12),good[1],good[2]]):
            with self.subTest(bad=bad):
                result = evaluate(bad)
                self.assertFalse(result['experiment_valid'])
                self.assertFalse(result['coverage_qualified'])
        visible = evaluate([good[0],w('ordinary',1,1),good[2]])
        self.assertFalse(visible['ordinary_activity_unobserved'])
        self.assertFalse(visible['coverage_qualified'])


if __name__ == '__main__': unittest.main()
