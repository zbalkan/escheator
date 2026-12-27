"""Public CLI and persistence contracts; no privileged collector attachment."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile

from escheator import Grant, Store, Tracker, positive_grants, load_config
from tests.test_escheator import event, G, H, J

HERE = Path(__file__).resolve().parents[1]


class ExtendedUnitTests(unittest.TestCase):
    def test_validate_config_unknown_fields(self):
        with tempfile.TemporaryDirectory() as d:
            config = Path(d) / "config.toml"
            config.write_text('retention_period="90d"\nsource_types=["source_t"]\nautomatic_remediation=true\n')
            with self.assertRaisesRegex(ValueError, "automatic_remediation"):
                load_config(config)

    def test_legacy_config_reports_migration(self):
        with tempfile.TemporaryDirectory() as d:
            config=Path(d)/"config.toml"
            config.write_text('retention_days=90\nsource_types=["source_t"]\n')
            with self.assertRaisesRegex(ValueError, 'retention_days.*retention_period'):
                load_config(config)

    def test_config_uses_explicit_scope(self):
        config = load_config(HERE / "escheator.toml")
        self.assertEqual(config.source_types, ("sshd_t",))
        self.assertEqual(config.retention_period, "90d")

    def test_multiple_allowed_bits_are_audited_subset(self):
        self.assertEqual(set(positive_grants(event(requested=7, audited=3,
            requested_perms=["read", "write", "getattr"], audited_perms=["read", "write"]))), {G, H})

    def test_reject_mixed_types_and_duplicate_names(self):
        for invalid in (
            event(audited=True), event(denied=False), event(requested=-1),
            event(requested=2**32), event(audited=3, audited_perms=["read", "read"]),
            event(tclass="file:read"), event(tcontext="u:r:target_t"), event(audited_unknown=True),
        ):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                positive_grants(invalid)


class PublicCLITests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.state = self.root / "state"

    def tearDown(self):
        self.temp.cleanup()

    def cli(self, *args):
        return subprocess.run([sys.executable, str(HERE / "src" / "escheator.py"),
                           "--state-dir", str(self.state), *map(str, args)],
                          cwd=self.root, capture_output=True, text=True, timeout=60)

    def test_demo_cycle_and_export(self):
        run = self.cli("--demo")
        self.assertEqual(run.returncode, 0, run.stderr)
        summary = json.loads((self.state / "summary.json").read_text())
        self.assertEqual(summary["mode"], "synthetic_demo")
        self.assertEqual(summary["inventory_count"], 3)
        self.assertEqual(summary["last_review_count"], 2)
        self.assertEqual(summary["pending_count"], 3)
        self.assertEqual(summary["last_review_status"], "not_observed")
        self.assertFalse(summary["coverage_qualified"])
        self.assertFalse(summary["automatic_remediation"])
        self.assertEqual(summary["dormant_confirmed"], 0)
        self.assertEqual(summary["health_this_process"]["first_observations"], 1)
        self.assertEqual(self.state.stat().st_mode & 0o777, 0o700)

        for _ in range(2):
            run = self.cli("--evidence", self.root)
            self.assertEqual(run.returncode, 0, run.stderr)
        files = sorted(self.root.glob("Escheator-PoC-evidence-*.zip"))
        self.assertEqual(len(files), 2)
        for file in files:
            self.assertEqual(file.stat().st_mode & 0o777, 0o600)
            with zipfile.ZipFile(file) as z:
                self.assertIsNone(z.testzip())
                self.assertEqual(set(z.namelist()), {"summary.json", "sha256.txt"})
                raw = z.read("summary.json")
                self.assertEqual(raw, (self.state / "summary.json").read_bytes())
                self.assertEqual(z.read("sha256.txt").decode(),
                                 hashlib.sha256(raw).hexdigest() + "  summary.json\n")

    def test_invalid_config_blocks_live_before_host_access(self):
        config = self.root / "invalid.toml"
        config.write_text('retention_period="0d"\nsource_types=["source_t"]\n')
        run = self.cli("--live", "--config", config)
        self.assertEqual(run.returncode, 1)
        summary = json.loads((self.state / "summary.json").read_text())
        self.assertEqual(summary["mode"], "live_interrupted")
        self.assertFalse(summary["coverage_qualified"])
        self.assertFalse((self.state / "escheator.duckdb").exists())

    def test_demo_and_live_state_separation(self):
        self.assertEqual(self.cli("--demo").returncode, 0)
        before = (self.state / "summary.json").read_bytes()
        run = self.cli("--live", "--config", HERE / "escheator.toml")
        self.assertEqual(run.returncode, 1)
        self.assertEqual((self.state / "summary.json").read_bytes(), before)
        self.assertFalse((self.state / "escheator.duckdb").exists())

    def test_writer_lock_blocks_second_writer(self):
        self.state.mkdir(mode=0o700)
        with (self.state / "writer.lock").open("a") as lock:
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            run = self.cli("--demo")
            self.assertEqual(run.returncode, 1)
            self.assertFalse((self.state / "demo.duckdb").exists())
            self.assertFalse((self.state / "summary.json").exists())

    def test_reject_nonprivate_state_directory(self):
        self.state.mkdir(mode=0o755)
        self.state.chmod(0o755)
        run = self.cli("--demo")
        self.assertEqual(run.returncode, 1)
        self.assertFalse((self.state / "demo.duckdb").exists())

    def test_invalid_evidence_does_not_create_archive(self):
        self.state.mkdir(mode=0o700)
        (self.state / "summary.json").write_text("not JSON")
        run = self.cli("--evidence", self.root)
        self.assertEqual(run.returncode, 1)
        self.assertEqual(list(self.root.glob("*.zip")), [])

    def test_persistence_never_promotes_unobserved_to_dormant(self):
        self.state.mkdir(mode=0o700)
        store = Store(self.state / "test.duckdb")
        try:
            store.initialise("fixture", {G, H, J}, 1)
            tracker = Tracker(store)
            tracker.activity(event())
            tracker.activity(event(audited_unknown=1))
            self.assertTrue(tracker.flush(minutes=1))
            report = store.summary()
            self.assertEqual(report["last_review_count"], 2)
            self.assertFalse(report["coverage_qualified"])
            self.assertEqual(report["dormant_confirmed"], 0)
        finally:
            store.close()


if __name__ == "__main__":
    unittest.main()
