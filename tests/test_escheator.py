import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from collections import namedtuple
from contextlib import contextmanager
from escheator import (Grant, RetentionPolicy, positive_grants, expand_inventory,
    parse_booleans, Store, Tracker, MinuteClock, Framer, atomic_summary, demo, evidence, load_config, parse_period)

G=Grant("source_t","target_t","file","read")
H=Grant("source_t","target_t","file","write")
J=Grant("source_t","target_t","file","getattr")


def event(**kw):
    d=dict(result=0, denied=0, requested=3, audited=1, requested_unknown=0,
           denied_unknown=0, audited_unknown=0, requested_perms="read write",
           audited_perms="read", scontext="u:r:source_t:s0", tcontext="u:r:target_t:s0:c1,c2", tclass="file")
    d.update(kw)
    return d


class UnitTests(unittest.TestCase):
    def test_positive_only_audited(self):
        self.assertEqual(positive_grants(event()),(G,))
        self.assertEqual(positive_grants(event(denied=2)),())
        self.assertEqual(positive_grants(event(result=-13)),())

    def test_reject_bad_evidence(self):
        for bad in (event(audited_unknown=1),event(audited_perms="read write"),
                    event(requested=0),event(audited=4),event(scontext="x"*128),
                    event(result=True),event(audited_perms="delete"),event(requested_unknown=None)):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                positive_grants(bad)

    def test_multi_bit(self):
        self.assertEqual(set(positive_grants(event(audited=3,audited_perms=["read","write"]))),{G,H})

    def test_framer_chunk_boundary_and_bad_lines(self):
        f=Framer()
        b=(json.dumps(event())+"\n").encode()
        self.assertEqual(list(f.feed(b[:13])),[])
        self.assertEqual(list(f.feed(b[13:]+b"{bad}\n")),[event()])
        self.assertEqual(f.invalid,1)
        self.assertEqual(list(f.feed(b"x"*65537)),[])
        self.assertEqual(list(f.feed(b"suffix\n"+b)),[event()])
        self.assertEqual(f.invalid,2)
        self.assertLessEqual(len(f.buffer),65536)

    def test_clock_accumulates_complete_minutes_without_drift(self):
        c=MinuteClock(0)
        self.assertEqual(c.elapsed(59),0)
        total=0
        for now in range(65,3901,65):
            minutes=c.elapsed(now)
            total+=minutes
            c.advance(minutes)
        self.assertEqual(total,65)
        self.assertEqual(c.elapsed(3959),0)
        self.assertEqual(c.elapsed(3960),1)

    def test_clock_discards_partial_interval_on_gap(self):
        c=MinuteClock(0)
        self.assertEqual(c.elapsed(125),2)
        c.reset(125)
        self.assertEqual(c.elapsed(184),0)
        self.assertEqual(c.elapsed(185),1)

    def test_config(self):
        self.assertEqual(RetentionPolicy("90d",("source_t",)).retention_period,"90d")
        for args in (("0d",("source_t",)),("90d",()),(90,("source_t",)),("90d",("source_t","source_t"))):
            with self.assertRaises(ValueError): RetentionPolicy(*args)

    def test_retention_period(self):
        for raw,expected in (("30d",43200),("1h",60),("1m",1),("24h",1440),("1d",1440),
                             ("3650d",5256000),("87600h",5256000),("5256000m",5256000)):
            with self.subTest(raw=raw): self.assertEqual(parse_period(raw),expected)
        for raw in (None,90,True,"","90","d","0d","01d","-1d","1.5h","1D","1M","1s","1w",
                    "1 d"," 1d","1d\n","1d12h","\u0661d","3651d","87601h","5256001m"):
            with self.subTest(raw=raw), self.assertRaises(ValueError): parse_period(raw)

    def test_collector_help_probes_exact_local_only_invocation(self):
        import escheator
        cfg=RetentionPolicy("1m", ("source_t",))
        manifest = "sha256:" + "a" * 64
        with patch.object(escheator,"command",side_effect=["Usage: ig run",manifest+"\n","ig fixture"]) as cmd, \
             patch.object(escheator,"collector_binary_digest",return_value="b"*64):
            self.assertEqual(escheator.collector_identity(cfg),escheator.digest([
                "manifest-and-executable-v2",escheator.collector_args(cfg),manifest,"b"*64,"ig fixture"]))
        self.assertIn("--extra-info=oci.digest",cmd.call_args_list[1].args[0])
        args=cmd.call_args_list[0].args[0]
        self.assertEqual(args,escheator.collector_args(cfg)+["--help"])
        self.assertIn("--host=true",args)
        self.assertIn("--pull=never",args)
        self.assertIn("--auto-mount-filesystems=false",args)
        self.assertIn("--collect-kstack=false",args)
        self.assertIn("--collect-ustack=false",args)

    def test_collector_identity_stable_and_content_sensitive(self):
        import escheator
        cfg=RetentionPolicy("1m", ("source_t",))
        def identity(manifest, executable):
            with patch.object(escheator,"command",side_effect=["help",manifest,"version"]), \
                 patch.object(escheator,"collector_binary_digest",return_value=executable):
                return escheator.collector_identity(cfg)
        a, b = "sha256:"+"a"*64, "sha256:"+"b"*64
        self.assertEqual(identity(a,"a"*64),identity(a+"\n","a"*64))
        self.assertNotEqual(identity(a,"a"*64),identity(b,"a"*64))
        self.assertNotEqual(identity(a,"a"*64),identity(a,"b"*64))
        for invalid in ("", "{}", "sha256:abc", '"'+a+'"', a+"\nextra"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                identity(invalid,"a"*64)

    def test_collector_arguments_affect_generation_identity(self):
        import escheator
        cfg = RetentionPolicy("1m", ("source_t",))
        args = escheator.collector_args(cfg)
        def identity(argv):
            with patch.object(escheator, "collector_args", return_value=argv), \
                 patch.object(escheator, "command", side_effect=["help", "sha256:"+"a"*64, "version"]), \
                 patch.object(escheator, "collector_binary_digest", return_value="b"*64):
                return escheator.collector_identity(cfg)
        self.assertNotEqual(identity(args), identity([arg for arg in args if arg != "--host=true"]))

    def test_activity_diagnostic_counts(self):
        from types import SimpleNamespace
        t = Tracker(SimpleNamespace(pending=lambda: {G: 1}))
        for raw in (event(), event(), event(result=-13), event(audited_unknown=1)):
            t.activity(raw)
        self.assertEqual(t.health["json_records"], 4)
        self.assertEqual(t.health["decoded_positive_grants"], 2)
        self.assertEqual(t.health["first_observations"], 1)
        self.assertEqual(t.health["unmatched_or_repeat_grants"], 1)
        self.assertEqual(t.health["nonpositive_records"], 1)
        self.assertEqual(t.health["invalid_events"], 1)

    def test_collector_failed_help_aborts_preflight(self):
        import escheator
        cfg=RetentionPolicy("1m", ("source_t",))
        with patch.object(escheator,"command",side_effect=RuntimeError("fixture unsupported flag")) as cmd:
            with self.assertRaises(RuntimeError):
                escheator.collector_identity(cfg)
        self.assertEqual(cmd.call_count,1)

    def test_boolean_parser(self):
        self.assertEqual(parse_booleans("a --> on\nb --> off\n"),{"a":True,"b":False})
        for raw in ("a on","a --> unknown","a --> on\na --> off"):
            with self.assertRaises(ValueError): parse_booleans(raw)

    def test_inventory_expansion_and_conditions(self):
        class Types:
            def __init__(self,*names):self.names=names
            def expand(self):return iter(self.names)
        class Rule:
            ruletype="allow"
            extended=False
            source=Types("source_t","other_t")
            target=Types("target_t","target2_t")
            tclass="file"
            perms=("read","write")
            def enabled(self,**kwargs):return kwargs["active"]
        r=Rule()
        self.assertEqual(len(expand_inventory([r,r],{"source_t"},{"active":True},4)),4)
        with self.assertRaises(ValueError): expand_inventory([r],{"source_t"},{"active":True},3)
        with self.assertRaises(ValueError): expand_inventory([r],{"source_t"},{"active":False},4)

    def test_inventory_expands_each_source_symbol_once_and_skips_unscoped_conditions(self):
        from types import SimpleNamespace
        from unittest.mock import Mock
        from escheator import Grant

        class Source:
            def __init__(self, symbol, members):
                self.symbol = symbol
                self.expand = Mock(return_value=tuple(members))
            def __str__(self):
                return self.symbol

        source = Source("group_attr", ("source_t", "other_t"))
        same = Source("group_attr", ("source_t", "other_t"))
        unscoped = Source("excluded_attr", ("excluded_t",))
        def rule(src, enabled, perms):
            return SimpleNamespace(ruletype="allow", extended=False, source=src,
                                   target=SimpleNamespace(expand=lambda: ("target_t",)),
                                   tclass="file", perms=perms, enabled=Mock(return_value=enabled))
        first = rule(source, True, ("read",))
        second = rule(same, True, ("write",))
        irrelevant = rule(unscoped, True, ("read",))
        disabled = rule(same, False, ("execute",))
        expected = {Grant(src, "target_t", "file", perm)
                    for src in ("source_t", "other_t") for perm in ("read", "write")}
        actual = expand_inventory([first, second, irrelevant, irrelevant, disabled],
                                  {"source_t", "other_t"}, {}, 4)
        self.assertEqual(actual, expected)
        source.expand.assert_called_once()
        same.expand.assert_not_called()
        unscoped.expand.assert_called_once()
        irrelevant.enabled.assert_not_called()
        disabled.enabled.assert_called_once()

    def test_atomic_snapshot(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"summary.json"
            atomic_summary(p,{"a":1})
            atomic_summary(p,{"a":2})
            self.assertEqual(json.loads(p.read_text()),{"a":2})
            self.assertEqual(list(Path(d).iterdir()),[p])


@unittest.skipUnless(importlib.util.find_spec("duckdb"),"DuckDB unavailable")
class MemoryStoreTests(unittest.TestCase):
    """Real SQL and transactions; no filesystem or timing requirements."""
    def setUp(self):
        self.store=Store(":memory:")
        self.addCleanup(self.store.close)
        self.store.initialise("one",{G,H,J},2)

    def test_idempotence_and_renew(self):
        t=Tracker(self.store)
        t.activity(event()); t.activity(event())
        self.assertEqual(len(t.dirty),1)
        self.assertEqual(len(t.pending),2)
        self.assertFalse(t.flush(minutes=1))
        self.assertEqual(self.store.state()["remaining"],1)
        self.assertTrue(t.flush(minutes=1))
        s=self.store.summary()
        self.assertEqual(s["last_review_count"],2)
        self.assertEqual(s["last_review_status"],"not_observed")
        self.assertEqual(s["dormant_confirmed"],0)
        self.assertFalse(s["coverage_qualified"])
        self.assertEqual(len(t.pending),3)
        self.assertEqual(self.store.state()["remaining"],2)
    def test_gap_does_not_decrement(self):
        t=Tracker(self.store)
        t.activity(event())
        t.flush(minutes=1,gap=True)
        self.assertEqual(self.store.state()["remaining"],2)
        self.assertEqual(self.store.state()["gaps"],1)
        self.assertEqual(self.store.summary()["observed_count"],1)
    def test_generation_resets(self):
        t=Tracker(self.store); t.activity(event()); t.flush(minutes=1)
        self.assertTrue(self.store.initialise("two",{G,J},2))
        self.assertEqual(self.store.state()["remaining"],2)
        self.assertEqual(set(self.store.pending()),{G,J})
    def test_multi_chunk_batch(self):
        grants = {Grant("source_t", f"target_{i}_t", "file", "read") for i in range(33000)}
        self.store.initialise("large", grants, 2)
        pending = self.store.pending()
        self.assertEqual(len(pending), 33000)
        ids = sorted(pending.values())
        observed = set(ids[:32769])
        self.store.commit(ids[:32769] + [ids[0], ids[16384], 999999])
        self.assertEqual(self.store.summary()["observed_count"], 32769)
        self.assertEqual(self.store.pending(), {g: i for g, i in pending.items() if i not in observed})
        self.assertTrue(self.store.commit([], minutes=2))
        self.assertEqual(self.store.summary()["last_review_count"], 231)
        self.assertEqual(self.store.pending(), pending)

    def test_bulk_checkpoint_rolls_back_after_first_write(self):
        grants = {Grant("source_t", f"target_{i}_t", "file", "read") for i in range(16385)}
        self.store.initialise("large", grants, 2)
        tracker = Tracker(self.store)
        # Supply all known IDs, just as first observations do; retry the same dirty list.
        tracker.dirty = sorted(tracker.pending.values())
        tracker.pending.clear()
        before = self.store.summary()
        real_db = self.store.db

        class FailSecondBatch:
            calls = 0

            def __getattr__(self, key):
                return getattr(real_db, key)

            def read_csv(self, *args, **kwargs):
                self.calls += 1
                if self.calls == 2:
                    raise RuntimeError("fixture observation batch failure")
                return real_db.read_csv(*args, **kwargs)

        with patch.object(self.store, "db", FailSecondBatch()):
            with self.assertRaisesRegex(RuntimeError, "fixture observation batch failure"):
                tracker.flush(minutes=1)
        self.assertEqual(self.store.summary(), before)
        self.assertEqual(len(self.store.pending()), len(grants))
        self.assertEqual(len(tracker.dirty), len(grants))
        self.assertFalse(tracker.flush(minutes=1))
        self.assertEqual(self.store.summary()["observed_count"], len(grants))
        self.assertEqual(self.store.state()["remaining"], 1)
        self.assertEqual(tracker.dirty, [])
        self.assertTrue(tracker.flush(minutes=1))
        self.assertEqual(self.store.summary()["last_review_count"], 0)
        self.assertEqual(set(tracker.pending), grants)

    def test_bulk_replacement_rolls_back_after_first_insert(self):
        tracker = Tracker(self.store)
        tracker.activity(event())
        tracker.flush(minutes=2)
        before = self.store.summary()
        pending = self.store.pending()
        real_db = self.store.db

        class FailSecondBatch:
            calls = 0
            def __getattr__(self, key):
                return getattr(real_db, key)
            def read_csv(self, *args, **kwargs):
                self.calls += 1
                if self.calls == 2:
                    raise RuntimeError("fixture bulk import failure")
                return real_db.read_csv(*args, **kwargs)

        grants = {Grant("source_t", f"target_{i}_t", "file", "read") for i in range(4097)}
        with patch.object(self.store, "db", FailSecondBatch()):
            with self.assertRaisesRegex(RuntimeError, "fixture bulk import failure"):
                self.store.initialise("changed", grants, 3)
        self.assertEqual(self.store.summary(), before)
        self.assertEqual(self.store.pending(), pending)

    def test_inventory_mismatch_rejected(self):
        with self.assertRaises(ValueError): self.store.initialise("one",{G,J},2)
    def test_delayed_checkpoint_completes_only_one_cycle(self):
        t=Tracker(self.store)
        t.activity(event())
        self.assertTrue(t.flush(minutes=20))
        s=self.store.summary()
        self.assertEqual(s["cycle"]["cycle"],2)
        self.assertEqual(s["cycle"]["remaining"],2)
        self.assertEqual(s["last_review_count"],2)
        self.assertEqual(s["cycle"]["unit"],"minutes")
        self.assertFalse(s["coverage_qualified"])

    def test_multiple_minutes_and_gap(self):
        self.store.initialise("long",{G,H,J},10)
        t=Tracker(self.store)
        self.assertFalse(t.flush(minutes=3))
        self.assertEqual(self.store.state()["remaining"],7)
        self.assertFalse(t.flush(minutes=6,gap=True))
        self.assertEqual(self.store.state()["remaining"],7)
        self.assertEqual(self.store.state()["gaps"],1)
        with self.assertRaises(ValueError):
            t.flush(minutes=-1)

    def test_same_boot_reload_resets(self):
        self.store.initialise("policy",{G,H,J},3,("boot-a",5))
        Tracker(self.store).flush(minutes=1)
        self.assertTrue(self.store.initialise("policy",{G,H,J},3,("boot-a",6)))
        self.assertEqual(self.store.state()["remaining"],3)
        self.assertEqual(self.store.state()["gaps"],0)


@unittest.skipUnless(importlib.util.find_spec("duckdb"),"DuckDB unavailable")
class PersistenceTests(unittest.TestCase):
    def setUp(self):
        self.dir=tempfile.TemporaryDirectory()
        self.path=Path(self.dir.name)/"db"
        self.store=Store(self.path)
        self.store.initialise("one",{G,H,J},2)
    def tearDown(self):
        self.store.close()
        self.dir.cleanup()
    def test_bulk_inventory_50000_grants_persist_and_keep_stable_ids(self):
        import time
        grants = {Grant("source_t", f"target_{i:05d}_t", "file", "read") for i in range(49999)}
        # Explicit VARCHAR typing must preserve numeric-looking policy identifiers.
        grants.add(Grant("1", "001", "file", "read"))
        start = time.perf_counter()
        self.assertTrue(self.store.initialise("large-file", grants, 2))
        print("file-backed 50000-grant initialisation seconds:", round(time.perf_counter() - start, 3))
        expected = {grant: i for i, grant in enumerate(sorted(grants))}
        self.assertEqual(self.store.pending(), expected)
        sample = next(iter(expected))
        self.store.commit([expected[sample]], minutes=1)
        self.store.close()
        self.store = Store(self.path)
        self.assertFalse(self.store.initialise("large-file", grants, 2))
        del expected[sample]
        self.assertEqual(self.store.pending(), expected)
        self.assertEqual(self.store.summary()["observed_count"], 1)
        self.assertEqual(self.store.state()["remaining"], 1)

    def test_restart_preserves_completed_units(self):
        t=Tracker(self.store); t.activity(event()); t.flush(minutes=1)
        self.store.close()
        self.store=Store(self.path)
        self.assertFalse(self.store.initialise("one",{G,H,J},2))
        self.assertEqual(self.store.state()["remaining"],1)
        self.assertEqual(self.store.state()["gaps"],1)
        self.assertNotIn(G,Tracker(self.store).pending)
    def test_legacy_state_is_reset_not_interpreted_as_minutes(self):
        self.store.db.execute("UPDATE cycle_state SET version=1, remaining=1")
        self.assertEqual(self.store.state()["unit"],"legacy")
        self.store.close()
        self.store=Store(self.path)
        self.assertTrue(self.store.initialise("one",{G,H,J},2))
        self.assertEqual(self.store.state()["version"],2)
        self.assertEqual(self.store.state()["remaining"],2)
        self.assertEqual(self.store.state()["unit"],"minutes")

    def test_migrate_original_schema(self):
        import duckdb
        path=Path(self.dir.name)/"old.duckdb"
        with duckdb.connect(str(path)) as db:
            db.execute("CREATE TABLE cycle_state(version INTEGER, generation VARCHAR, retention INTEGER, remaining INTEGER, cycle BIGINT, gaps BIGINT, review_cycle BIGINT, review_gaps BIGINT)")
            db.execute("INSERT INTO cycle_state VALUES (1,'one',90,1,1,0,NULL,NULL)")
        old=Store(path)
        try:
            self.assertTrue(old.initialise("one",{G,H,J},129600))
            self.assertEqual(old.state()["remaining"],129600)
            self.assertEqual(old.state()["version"],2)
        finally:
            old.close()

    def test_reboot_resumes_only_matching_inventory_and_policy(self):
        self.store.initialise("policy",{G,H,J},3,("boot-a",5))
        t=Tracker(self.store)
        t.activity(event())
        t.flush(minutes=1)
        self.store.close()
        self.store=Store(self.path)
        self.assertFalse(self.store.initialise("policy",{G,H,J},3,("boot-b",1)))
        self.assertEqual(self.store.state()["remaining"],2)
        self.assertEqual(self.store.state()["gaps"],1)
        self.assertNotIn(G,Tracker(self.store).pending)
        with self.assertRaises(ValueError):
            self.store.initialise("policy",{G,J},3,("boot-c",1))
        self.assertTrue(self.store.initialise("changed-policy",{G,H,J},3,("boot-c",1)))
        self.assertEqual(self.store.state()["remaining"],3)


@unittest.skipUnless(importlib.util.find_spec("duckdb"),"DuckDB unavailable")
class SimulatedObserverTests(unittest.TestCase):
    """Synthetic collector subprocess with actual observer and file-backed state."""
    def setUp(self):
        self.dir=tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)

    @contextmanager
    def simulated_host(self, delay=0, lifetime=20, guard=None, payload=None):
        import subprocess
        import sys
        import types
        import escheator
        # A benign synthetic NDJSON child; no real collector or host policy access.
        fake_guard=guard if guard is not None else {"host":"fixture-host","boot":"fixture","policyload":1,"booleans":{}}
        original_popen=subprocess.Popen
        def fake_child(_args, **kwargs):
            emitted=json.dumps(event()) if payload is None else payload
            return original_popen([sys.executable,"-c",
                 "import os,time; time.sleep("+repr(delay)+"); os.write(1,"+repr((emitted+"\n").encode())+"); time.sleep("+repr(lifetime)+")"],**kwargs)
        escheator.STOP=False
        # Replace only the SETools fixture; patch.dict(sys.modules, ...) would also
        # unload any native DuckDB modules imported while the observer runs.
        missing = object()
        original_setools = sys.modules.get("setools", missing)
        sys.modules["setools"] = types.SimpleNamespace(__version__="fixture")
        try:
            with patch.object(escheator,"host_guard",return_value=fake_guard), \
                 patch.object(escheator,"collector_identity",return_value="fixture"), \
                 patch.object(escheator,"policy_digest",return_value="fixture"), \
                 patch.object(escheator,"inventory",return_value={G,H,J}), \
                 patch.object(escheator.os,"geteuid",return_value=0), \
                 patch.object(escheator.subprocess,"Popen",side_effect=fake_child):
                yield escheator
        finally:
            if original_setools is missing:
                sys.modules.pop("setools", None)
            else:
                sys.modules["setools"] = original_setools
            escheator.STOP=False

    def simulate_until(self,period,stop_when,**host):
        root=Path(self.dir.name)
        with self.simulated_host(**host) as escheator:
            original_publish=escheator.publish
            def publish_then_stop(store,*args):
                original_publish(store,*args)
                if stop_when(store.state()):
                    escheator.signal_stop()
            with patch.object(escheator,"publish",side_effect=publish_then_stop):
                escheator.live(RetentionPolicy(period,("source_t",)),root)
        return json.loads((root/"summary.json").read_text())

    @contextmanager
    def scripted_time(self, seconds=60):
        """Advance only at a real readable pipe boundary, without mocking accounting."""
        import escheator
        from types import SimpleNamespace
        now = 0
        real_selector = escheator.selectors.DefaultSelector

        class TimedSelector:
            def __init__(self):
                self.selector = real_selector()
            def register(self, *args):
                return self.selector.register(*args)
            def select(self, timeout):
                nonlocal now
                ready = self.selector.select(timeout)
                if ready:
                    now += seconds
                return ready
            def close(self):
                self.selector.close()

        with patch.object(escheator, 'time', SimpleNamespace(monotonic=lambda: now)), \
             patch.object(escheator.selectors, 'DefaultSelector', TimedSelector):
            yield

    def test_invalid_input_prevents_countdown_but_keeps_verified_positive(self):
        payload = json.dumps(event()) + "\n" + json.dumps(event(audited_unknown=1))
        with self.scripted_time():
            summary = self.simulate_until('1m', lambda state: state['gaps'] > 0, payload=payload)
        self.assertEqual(summary['cycle']['remaining'], 1)
        self.assertIsNone(summary['cycle']['review_cycle'])
        self.assertEqual(summary['observed_count'], 1)
        self.assertEqual(summary['health_this_process']['invalid_events'], 1)
        self.assertFalse(summary['coverage_qualified'])

    def test_policy_drift_discards_uncommitted_activity(self):
        guard = {"host":"host-a","boot":"boot-a","policyload":1,"booleans":{}}
        changed = {**guard, 'policyload': 2}
        root = Path(self.dir.name)
        with self.simulated_host(guard=guard) as escheator, self.scripted_time():
            with patch.object(escheator, 'host_guard', side_effect=[guard, guard, changed]):
                with self.assertRaisesRegex(RuntimeError, 'policy/enforcement changed'):
                    escheator.live(RetentionPolicy('1m', ('source_t',)), root)
        summary = json.loads((root/'summary.json').read_text())
        self.assertEqual(summary['mode'], 'live_interrupted')
        self.assertEqual(summary['observed_count'], 0)
        self.assertEqual(summary['cycle']['remaining'], 1)
        self.assertFalse(summary['coverage_qualified'])

    def test_collector_disconnect_is_not_a_completed_review(self):
        root = Path(self.dir.name)
        with self.simulated_host(lifetime=0) as escheator, self.scripted_time(seconds=0):
            with self.assertRaisesRegex(RuntimeError, 'Gadget (stdout closed|stopped)'):
                escheator.live(RetentionPolicy('1m', ('source_t',)), root)
        summary = json.loads((root/'summary.json').read_text())
        self.assertEqual(summary['mode'], 'live_interrupted')
        self.assertIsNone(summary['cycle']['review_cycle'])
        self.assertEqual(summary['cycle']['remaining'], 1)
        self.assertEqual(summary['observed_count'], 0)
        self.assertFalse(summary['coverage_qualified'])

    def test_simulated_live_process_and_graceful_stop(self):
        import threading
        root=Path(self.dir.name)
        cfg=RetentionPolicy("2d",("source_t",),checkpoint_seconds=5)
        with self.simulated_host(delay=2) as escheator:
            original=Tracker.activity
            received=threading.Event()
            def activity_then_stop(tracker,event):
                original(tracker,event)
                if tracker.health["first_observations"]:
                    received.set()
                    escheator.signal_stop()
            timer=threading.Timer(15,escheator.signal_stop)
            try:
                with patch.object(Tracker,"activity",activity_then_stop):
                    timer.start()
                    escheator.live(cfg,root)
            finally:
                timer.cancel()
                timer.join()
            self.assertTrue(received.is_set(),"synthetic event did not arrive before timeout")
        summary=json.loads((root/"summary.json").read_text())
        self.assertEqual(summary["mode"],"live_stopped")
        self.assertEqual(summary["observed_count"],1)
        self.assertEqual(summary["pending_count"],2)
        self.assertEqual(summary["cycle"]["remaining"],2880)
        self.assertFalse(summary["coverage_qualified"])

    def test_live_cycle_completes_on_configured_unit(self):
        # Advance at the real transport boundary; the tracker and clock stay genuine.
        with self.scripted_time(seconds=120):
            summary=self.simulate_until("2m",lambda state:state["review_cycle"] is not None,delay=0.1)
        self.assertEqual(summary["cycle"]["review_cycle"],1)
        self.assertEqual(summary["metadata"]["retention_period"],"2m")
        self.assertEqual(summary["metadata"]["retention_minutes"],2)
        self.assertEqual(summary["last_review_count"],2)
        self.assertEqual(summary["pending_count"],3)
        self.assertFalse(summary["coverage_qualified"])

    def test_equivalent_periods_preserve_generation_different_period_resets(self):
        immediately=lambda _:True
        first=self.simulate_until("1d",immediately)
        same=self.simulate_until("24h",immediately)
        changed=self.simulate_until("30m",immediately)
        self.assertEqual(same["cycle"]["generation"],first["cycle"]["generation"])
        self.assertGreater(same["cycle"]["gaps"],first["cycle"]["gaps"])
        self.assertNotEqual(changed["cycle"]["generation"],first["cycle"]["generation"])
        self.assertEqual(changed["cycle"]["retention"],30)
        self.assertEqual(changed["cycle"]["gaps"],first["cycle"]["gaps"])

    def test_live_reboot_preserves_completed_minutes_and_host_change_resets(self):
        first_guard={"host":"host-a","boot":"boot-a","policyload":5,"booleans":{}}
        new_guard={**first_guard,"boot":"boot-b","policyload":1}
        with self.scripted_time():
            first=self.simulate_until("3m",lambda state:state["remaining"]==2,guard=first_guard)
        reboot=self.simulate_until("3m",lambda _:True,guard=new_guard)
        self.assertEqual(reboot["cycle"]["generation"],first["cycle"]["generation"])
        self.assertEqual(reboot["cycle"]["remaining"],2)
        self.assertGreater(reboot["cycle"]["gaps"],first["cycle"]["gaps"])
        self.assertEqual(reboot["observed_count"],1)
        copied=self.simulate_until("3m",lambda _:True,guard={**new_guard,"host":"host-b"})
        self.assertNotEqual(copied["cycle"]["generation"],reboot["cycle"]["generation"])
        self.assertEqual(copied["cycle"]["remaining"],3)
        self.assertEqual(copied["observed_count"],0)

    def test_shutdown_policy_drift_reports_interruption(self):
        root=Path(self.dir.name)
        guard={"host":"host-a","boot":"boot-a","policyload":1,"booleans":{}}
        changed={**guard,"policyload":2}
        with self.simulated_host(guard=guard) as escheator:
            original=escheator.publish
            def stop_after_publish(*args):
                original(*args)
                escheator.signal_stop()
            with patch.object(escheator,"host_guard",side_effect=[guard,guard,changed]), \
                 patch.object(escheator,"publish",side_effect=stop_after_publish):
                with self.assertRaisesRegex(RuntimeError,"during shutdown"):
                    escheator.live(RetentionPolicy("1m",("source_t",)),root)
        summary=json.loads((root/"summary.json").read_text())
        self.assertEqual(summary["mode"],"live_interrupted")
        self.assertFalse(summary["coverage_qualified"])
        self.assertEqual(summary["cycle"]["remaining"],1)

    @unittest.skipUnless(os.environ.get("ESCHEATOR_REAL_MINUTE")=="1", "opt-in real-minute simulation")
    def test_real_minute_simulated_collector(self):
        import time
        started=time.monotonic()
        summary=self.simulate_until("1m",lambda state:state["review_cycle"] is not None,lifetime=100)
        self.assertGreaterEqual(time.monotonic()-started,60)
        self.assertEqual(summary["cycle"]["review_cycle"],1)
        self.assertEqual(summary["last_review_count"],2)
        self.assertEqual(summary["pending_count"],3)
        self.assertFalse(summary["coverage_qualified"])

    def test_evidence(self):
        import zipfile
        d=Path(self.dir.name)
        demo(d)
        evidence(d,d)
        files=list(d.glob("Escheator-PoC-evidence-*.zip"))
        self.assertEqual(len(files),1)
        with zipfile.ZipFile(files[0]) as z:
            self.assertIsNone(z.testzip())
            s=json.loads(z.read("summary.json"))
            self.assertEqual(s["mode"],"synthetic_demo")
            self.assertEqual(s["last_review_count"],2)
            self.assertFalse(s["coverage_qualified"])

if __name__=="__main__":
    unittest.main()
