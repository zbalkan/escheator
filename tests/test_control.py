"""CTL-01..09: protocol, real Unix transport and committed accounting contracts."""
import importlib.util
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from escheator import Grant, RetentionPolicy, Store, Tracker

CFG = RetentionPolicy('1m', ('source_t',))
G = Grant('source_t', 'target_t', 'file', 'read')
H = Grant('source_t', 'target_t', 'file', 'write')
J = Grant('source_t', 'second_t', 'dir', 'search')
SNAP = {'mode': 'live_audited_only', 'coverage_qualified': False,
        'automatic_remediation': False, 'health_this_process': {'json_records': 3}}


def wire(command='status', options=None, version=1):
    return json.dumps({'version': version, 'command': command, 'options': options or {}}).encode() + b'\n'


class ProtocolTests(unittest.TestCase):
    def call(self, raw):
        from control import handle_request
        return handle_request(raw, None, CFG, SNAP)

    def test_CTL02_summary_config_health_and_version(self):
        for command, expected in [('status', SNAP), ('export', SNAP), ('health', SNAP['health_this_process'])]:
            self.assertEqual(self.call(wire(command)), {'version': 1, 'ok': True, 'result': expected})
        self.assertEqual(self.call(wire('config'))['result']['source_types'], ['source_t'])
        self.assertEqual(self.call(wire('version'))['result']['protocol_version'], 1)

    def test_CTL05_reject_bad_requests_and_mutations(self):
        cases = [(b'not json\n', 'invalid_request'), (b'{}\n', 'invalid_request'),
                 (wire(version=2), 'unsupported_version'), (wire(version=True), 'invalid_request'),
                 (wire('escheat'), 'unknown_command'), (wire('status', {'path': '/tmp/not-allowed'}), 'invalid_request'),
                 (wire('inventory', {'limit': True}), 'invalid_request'), (wire('inventory', {'limit': 257}), 'invalid_request'),
                 (wire('inventory', {'offset': -1}), 'invalid_request'), (wire('inventory', {'source': "x' OR 1=1"}), 'invalid_request'),
                 (b'{"version":1,"version":1,"command":"status"}\n', 'invalid_request'),
                 (b'x'*4097+b'\n', 'invalid_request'), (wire()+wire(), 'invalid_request')]
        for raw, code in cases:
            with self.subTest(raw=raw[:90]):
                result = self.call(raw)
                self.assertFalse(result['ok'])
                self.assertEqual(result['error']['code'], code)

    def test_CTL05_internal_errors_are_generic(self):
        class StoreError:
            def state(self):
                raise RuntimeError('private database details')
        from control import handle_request
        result = handle_request(wire('inventory'), StoreError(), CFG, SNAP)
        self.assertEqual(result['error']['code'], 'internal_error')
        self.assertNotIn('private database', json.dumps(result))


class SocketTests(unittest.TestCase):
    def test_CTL01_06_07_09_socket_cli_and_slow_peer(self):
        from control import ControlServer, handle_request
        from escheatorctl import request
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/'control.sock'
            with ControlServer(path, lambda raw: handle_request(raw, None, CFG, SNAP)) as server:
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                stop = threading.Event()
                def pump():
                    while not stop.wait(.005):
                        server.poll()
                thread = threading.Thread(target=pump)
                thread.start()
                try:
                    with socket.socket(socket.AF_UNIX) as slow:
                        slow.connect(str(path)); slow.sendall(b'{')
                        self.assertEqual(request(path, 'status'), SNAP)
                        proc = subprocess.run([sys.executable, str(Path(__file__).resolve().parents[1] / 'src/escheatorctl.py'), '--socket', str(path), 'health', '--json'], capture_output=True, text=True, timeout=20)
                        self.assertEqual(proc.returncode, 0, proc.stderr)
                        self.assertEqual(json.loads(proc.stdout), SNAP['health_this_process'])
                    with socket.socket(socket.AF_UNIX) as peer:
                        peer.settimeout(3); peer.connect(str(path)); peer.sendall(b'x'*4097+b'\n')
                        with peer.makefile('rb') as reply:
                            self.assertFalse(json.loads(reply.readline())['ok'])
                    with self.assertRaises((ValueError, RuntimeError)):
                        request(path, 'escheat')
                    self.assertEqual(request(path, 'status'), SNAP)
                finally:
                    stop.set(); thread.join(3)
            self.assertFalse(path.exists())
            proc = subprocess.run([sys.executable, str(Path(__file__).resolve().parents[1] / 'src/escheatorctl.py'), '--socket', str(path), 'status'], capture_output=True, text=True, timeout=20)
            self.assertNotEqual(proc.returncode, 0)

    def test_CTL07_capacity_and_deadline_recover_without_blocking(self):
        from contextlib import ExitStack
        from control import ControlServer, handle_request
        with tempfile.TemporaryDirectory() as d, ExitStack() as peers:
            path = Path(d)/'control.sock'
            with ControlServer(path, lambda raw: handle_request(raw, None, CFG, SNAP)) as server:
                def connect():
                    peer = peers.enter_context(socket.socket(socket.AF_UNIX))
                    peer.settimeout(2)
                    peer.connect(str(path))
                    server.poll()
                    return peer
                with patch('control.time.monotonic', return_value=100):
                    admitted = [connect() for _ in range(8)]
                    excess = connect()
                    self.assertEqual(excess.recv(1), b'')
                # No sleeping or clock-race assumptions: exactly at the deadline,
                # the idle peers must close and capacity must become reusable.
                with patch('control.time.monotonic', return_value=105):
                    server.poll()
                    for peer in admitted:
                        self.assertEqual(peer.recv(1), b'')
                    fresh = connect()
                    fresh.sendall(wire())
                    server.poll()
                    server.poll()
                    with fresh.makefile('rb') as reply:
                        self.assertEqual(json.loads(reply.readline())['result'], SNAP)

    def test_CTL06_never_overwrite_existing_path_or_unsafe_parent(self):
        from control import ControlServer
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/'control.sock'; path.write_text('keep')
            with self.assertRaises((OSError, ValueError)):
                with ControlServer(path, lambda _: {}): pass
            self.assertEqual(path.read_text(), 'keep')
            path.unlink(); os.chmod(d, 0o755)
            with self.assertRaises((OSError, ValueError)):
                with ControlServer(path, lambda _: {}): pass


@unittest.skipUnless(importlib.util.find_spec('duckdb'), 'requires real DuckDB')
class AccountingControlTests(unittest.TestCase):
    def test_CTL03_04_committed_pages_and_review(self):
        from control import handle_request
        store = Store(':memory:')
        try:
            store.initialise('fixture', {G,H,J}, 1)
            def page(command, **opts):
                response = handle_request(wire(command, opts), store, CFG, store.summary())
                self.assertTrue(response['ok'], response)
                return response['result']
            self.assertEqual(page('review')['items'], [])
            self.assertIsNone(page('review')['review_cycle'])
            initial = page('inventory', limit=1)
            self.assertEqual(initial['items'], [J._asdict()])
            self.assertEqual(initial['next_offset'], 1)
            self.assertEqual(page('inventory', offset=1)['items'], [G._asdict(), H._asdict()])
            self.assertEqual(page('inventory', source='source_t', target='target_t', **{'class':'file','permission':'read'})['items'], [G._asdict()])
            self.assertEqual(page('inventory', offset=3)['items'], [])
            tracker = Tracker(store)
            from tests.test_escheator import event
            tracker.activity(event())
            self.assertEqual(page('activity')['items'], [])  # no forced checkpoint
            tracker.flush()
            self.assertEqual(page('activity')['items'], [G._asdict()])
            self.assertEqual(page('pending')['items'], [J._asdict(), H._asdict()])
            tracker.flush(minutes=1)
            self.assertEqual(page('review')['items'], [J._asdict(),H._asdict()])
            self.assertEqual(page('review')['review_cycle'], 1)
            self.assertEqual(page('activity')['items'], [])
            self.assertEqual(page('inventory')['generation'], 'fixture')
        finally:
            store.close()


if __name__ == '__main__':
    unittest.main()
