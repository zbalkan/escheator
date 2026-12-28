#!/usr/bin/env python3
"""Escheator 0.1: positive audited evidence, fixed retention cycles, no enforcement."""
from __future__ import annotations

import argparse
import ctypes
import ctypes.util
import csv
import datetime as dt
import hashlib
import fcntl
import json
import os
import platform
import re
import selectors
import shutil
import signal
import subprocess
import sys
import time
import uuid
import zipfile
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import NamedTuple

VERSION = "0.1.0"
STATE_VERSION = 2
MINUTE_SECONDS = 60
RETENTION_UNITS = {"d": 1440, "h": 60, "m": 1}
MAX_RETENTION_MINUTES = 3650 * RETENTION_UNITS["d"]
MAX_LINE = 65536
MAX_U32 = 0xffffffff
DEFAULT_GADGET = "ghcr.io/inspektor-gadget/gadget/trace_selinux:latest"
STOP = False
IDENT = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,255}\Z")
PERIOD = re.compile(r"([1-9][0-9]{0,6})([dhm])\Z")


class Grant(NamedTuple):
    source_type: str
    target_type: str
    object_class: str
    permission: str


def parse_period(v):
    """Normalise a positive duration string to whole minutes."""
    match = PERIOD.match(v) if isinstance(v, str) else None
    if match is None:
        raise ValueError("retention_period must be a positive integer followed by d, h or m (minutes), e.g. 30d")
    minutes = int(match[1]) * RETENTION_UNITS[match[2]]
    if minutes > MAX_RETENTION_MINUTES:
        raise ValueError("retention_period must not exceed 3650d")
    return minutes


@dataclass(frozen=True)
class RetentionPolicy:
    retention_period: str
    source_types: tuple[str, ...]
    max_grants: int = 250000
    checkpoint_seconds: int = 30
    gadget: str = DEFAULT_GADGET

    def __post_init__(self):
        parse_period(self.retention_period)
        if not self.source_types or len(self.source_types) > 32 or len(set(self.source_types)) != len(self.source_types):
            raise ValueError("select 1..32 distinct concrete source types")
        for value in self.source_types:
            name(value)
        if type(self.max_grants) is not int or not 1 <= self.max_grants <= 1000000:
            raise ValueError("max_grants must be 1..1000000")
        if type(self.checkpoint_seconds) is not int or not 5 <= self.checkpoint_seconds <= 300:
            raise ValueError("checkpoint_seconds must be 5..300")
        if not isinstance(self.gadget, str) or not self.gadget or self.gadget.startswith("-") or any(c.isspace() for c in self.gadget):
            raise ValueError("invalid trusted local gadget reference")


def name(v):
    if not isinstance(v, str) or not IDENT.fullmatch(v):
        raise ValueError("invalid policy identifier")
    return v


def context_type(v):
    # The reviewed gadget uses a fixed context buffer. Reject possible truncation.
    if not isinstance(v, str) or len(v.encode("utf-8")) >= 127:
        raise ValueError("missing/possibly truncated context")
    parts = v.split(":", 3)
    if len(parts) != 4 or any(not p for p in parts) or any(c.isspace() or c == "\x00" for c in v):
        raise ValueError("invalid full context")
    return name(parts[2])


def mask(v):
    if type(v) is not int or not 0 <= v <= MAX_U32:
        raise ValueError("invalid access mask")
    return v


def perms(v, bits):
    if isinstance(v, str):
        v = v.split()
    if not isinstance(v, list) or len(v) > 32:
        raise ValueError("invalid permission names")
    keys = {name(x) for x in v}
    if len(keys) != len(v) or len(keys) != bin(bits).count("1"):
        raise ValueError("mask/name cardinality mismatch")
    return keys


def positive_grants(event):
    """Only explicit, fully allowed, decoded audited bits; never all requested bits."""
    if not isinstance(event, dict) or type(event.get("result")) is not int:
        raise ValueError("unsupported event schema")
    denied = mask(event.get("denied"))
    if event["result"] != 0 or denied != 0:
        return ()
    for k in ("requested_unknown", "denied_unknown", "audited_unknown"):
        if mask(event.get(k)) != 0:
            raise ValueError("unresolved access bits")
    a, r = mask(event.get("audited")), mask(event.get("requested"))
    if not a or not r or a & ~r:
        raise ValueError("invalid audited subset")
    ap, rp = perms(event.get("audited_perms"), a), perms(event.get("requested_perms"), r)
    if not ap <= rp:
        raise ValueError("inconsistent permission names")
    s, t = context_type(event.get("scontext")), context_type(event.get("tcontext"))
    c = name(event.get("tclass"))
    if len(c.encode()) >= 31:
        raise ValueError("possibly truncated class")
    return tuple(Grant(s, t, c, p) for p in ap)


def expand_inventory(rules, scope, booleans, limit):
    """Enumerate ordinary enabled type-level allow tuples; not effective access proof."""
    result = set()
    # Within one compiled policy, a source type or attribute has a stable name and
    # membership. Cache only its intersection with the configured concrete scope.
    source_membership = {}
    for rule in rules:
        if str(rule.ruletype) != "allow" or rule.extended:
            continue
        source = rule.source
        symbol = str(source)
        if symbol not in source_membership:
            source_membership[symbol] = {name(str(x)) for x in source.expand()} & scope
        sources = source_membership[symbol]
        if not sources or not rule.enabled(**booleans):
            continue
        klass = name(str(rule.tclass))
        ps = tuple(name(str(x)) for x in rule.perms)
        for obj in rule.target.expand():
            target = name(str(obj))
            for src in sources:
                for p in ps:
                    result.add(Grant(src, target, klass, p))
                    if len(result) > limit:
                        raise ValueError("inventory exceeds max_grants; narrow source_types")
    if not result:
        raise ValueError("empty inventory; verify source_types and policy")
    return result


def inventory(policy, booleans):
    import setools
    p = setools.SELinuxPolicy("/sys/fs/selinux/policy")
    concrete = {str(t) for t in p.types()}
    scope = set(policy.source_types)
    if not scope <= concrete:
        raise ValueError("configured source_types are not all concrete policy types")
    policy_booleans = {str(b) for b in p.bools()}
    if not policy_booleans <= booleans.keys():
        raise ValueError("missing runtime Boolean values")
    query = setools.TERuleQuery(p, ruletype=["allow"])
    return expand_inventory(query.results(), scope, booleans, policy.max_grants)


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def command(argv, limit=2*1024*1024):
    # Only small trusted administrative command output (never gadget stream).
    r = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                       stderr=subprocess.DEVNULL, timeout=15, check=True,
                       env=dict(os.environ, LC_ALL="C"))
    if len(r.stdout) > limit:
        raise ValueError("administrative output limit exceeded")
    return r.stdout.decode("utf-8", "strict")


def parse_booleans(raw):
    result = {}
    for line in raw.splitlines():
        bits = line.split()
        if len(bits) != 3 or bits[1] != "-->" or bits[2] not in ("on", "off"):
            raise ValueError("unexpected getsebool output")
        key = name(bits[0])
        if key in result:
            raise ValueError("duplicate Boolean")
        result[key] = bits[2] == "on"
    return result


def policyload():
    libname = ctypes.util.find_library("selinux")
    if not libname:
        raise RuntimeError("libselinux not available")
    lib = ctypes.CDLL(libname)
    if lib.selinux_status_open(0) < 0:
        raise RuntimeError("SELinux status page unavailable")
    try:
        version = lib.selinux_status_policyload()
        if version < 0:
            raise RuntimeError("policyload unavailable")
        return version
    finally:
        lib.selinux_status_close()


def host_guard():
    """Read-only state token. Unknown or non-enforcing means no live accounting."""
    if Path("/sys/fs/selinux/enforce").read_text().strip() != "1":
        raise RuntimeError("SELinux enforcing state required")
    before = policyload()
    b = parse_booleans(command(["getsebool", "-a"]))
    after = policyload()
    if before != after:
        raise RuntimeError("policy changed during status read")
    machine_id = Path("/etc/machine-id").read_text().strip()
    if not re.fullmatch(r"[0-9a-f]{32}", machine_id) or machine_id == "0" * 32:
        raise RuntimeError("stable host identity unavailable")
    return {"host": digest(machine_id), "boot": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
            "policyload": after, "booleans": b}


def policy_digest():
    h = hashlib.sha256()
    total = 0
    with open("/sys/fs/selinux/policy", "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            total += len(chunk)
            if total > 128*1024*1024:
                raise ValueError("running policy too large")
            h.update(chunk)
    return h.hexdigest()


def collector_args(cfg):
    return ["ig", "run", cfg.gadget, "--pull=never", "--auto-mount-filesystems=false",
            "--host=true", "--denials-only=false", "--collect-kstack=false", "--collect-ustack=false", "-o", "json"]


def collector_manifest(cfg):
    # The installed IG release exposes the resolved local OCI manifest digest.
    # Full inspect metadata can vary even for exactly the same image.
    manifest = command(["ig", "image", "inspect", cfg.gadget, "--extra-info=oci.digest",
                        "--auto-mount-filesystems=false", "-o", "json"]).strip()
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", manifest):
        raise ValueError("resolved local Gadget manifest digest unavailable")
    return manifest


def collector_binary_digest():
    executable = shutil.which("ig")
    if not executable:
        raise RuntimeError("Inspektor Gadget executable unavailable")
    h = hashlib.sha256()
    with open(executable, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def collector_identity(cfg):
    # Probe the exact local invocation. Identity is content-based, not a hash
    # of volatile inspect metadata. Administrator provenance checks still apply.
    command(collector_args(cfg) + ["--help"])
    return digest(["manifest-and-executable-v2", collector_args(cfg), collector_manifest(cfg),
                   collector_binary_digest(), command(["ig", "version"]).strip()])


class Store:
    """One writer; transaction commits evidence and cycle changes together."""
    def __init__(self, path):
        import duckdb
        self.db = duckdb.connect(str(path))
        self.db.execute("CREATE TABLE IF NOT EXISTS cycle_state(version INTEGER, generation VARCHAR, retention INTEGER, remaining INTEGER, cycle BIGINT, gaps BIGINT, review_cycle BIGINT, review_gaps BIGINT)")
        self.db.execute("ALTER TABLE cycle_state ADD COLUMN IF NOT EXISTS boot_digest VARCHAR")
        self.db.execute("ALTER TABLE cycle_state ADD COLUMN IF NOT EXISTS policyload BIGINT")
        self.db.execute("CREATE TABLE IF NOT EXISTS inventory(id INTEGER PRIMARY KEY, source_type VARCHAR NOT NULL, target_type VARCHAR NOT NULL, object_class VARCHAR NOT NULL, permission VARCHAR NOT NULL, observed BOOLEAN NOT NULL)")
        self.db.execute("CREATE TABLE IF NOT EXISTS last_review(id INTEGER PRIMARY KEY)")
        self.db.execute("CREATE TEMP TABLE staged_ids(id INTEGER)")

    def close(self):
        self.db.close()

    def state(self):
        rows = self.db.execute("SELECT * FROM cycle_state").fetchall()
        if len(rows) > 1:
            raise ValueError("invalid cycle_state")
        if not rows:
            return None
        keys = ("version","generation","retention","remaining","cycle","gaps","review_cycle","review_gaps","boot_digest","policyload")
        s = dict(zip(keys, rows[0]))
        if s["version"] not in (1, STATE_VERSION) or not 1 <= s["remaining"] <= s["retention"] or s["cycle"] < 1:
            raise ValueError("unsupported or corrupt state")
        s["unit"] = "minutes" if s["version"] == STATE_VERSION else "legacy"
        return s

    def initialise(self, generation, grants, retention, session=(None, None)):
        if type(retention) is not int or not 1 <= retention <= MAX_RETENTION_MINUTES:
            raise ValueError("retention must be whole minutes within the supported range")
        boot, policyload_counter = session
        old = self.state()
        # Same-boot policy reloads invalidate the cycle even if content returned to its prior state.
        # Across boots, content identity and exact inventory equality are required; downtime is a gap.
        same_boot_reload = old and old["boot_digest"] == boot and old["policyload"] != policyload_counter
        if (old and old["version"] == STATE_VERSION and old["generation"] == generation
                and old["retention"] == retention and not same_boot_reload):
            # Do not silently resume an inconsistent inventory.
            rows = self.db.execute("SELECT source_type,target_type,object_class,permission FROM inventory").fetchall()
            if {Grant(*r) for r in rows} != grants or len(rows) != len(grants):
                raise ValueError("persisted inventory does not match generation")
            self.db.execute("UPDATE cycle_state SET gaps=gaps+1, boot_digest=?, policyload=?", [boot, policyload_counter])
            return False
        self.db.execute("BEGIN")
        try:
            self.db.execute("DELETE FROM last_review")
            self.db.execute("DELETE FROM inventory")
            self.db.execute("DELETE FROM cycle_state")
            self.db.execute("INSERT INTO cycle_state VALUES (?,?,?,?,1,0,NULL,NULL,?,?)", [STATE_VERSION, generation, retention, retention, boot, policyload_counter])
            ordered = sorted(grants)
            for i in range(0, len(ordered), 4096):
                # Use a bounded anonymous Linux memory file, not the Python file-like
                # adapter (which requires fsspec). The file is never named on disk.
                # The native reader receives a path and fixed types, not SQL fragments.
                with os.fdopen(os.memfd_create("escheator-inventory", os.MFD_CLOEXEC),
                               "w+", encoding="utf-8", newline="") as batch:
                    csv.writer(batch, lineterminator="\n").writerows(
                        (row_id, *grant, False) for row_id, grant in enumerate(ordered[i:i+4096], i))
                    batch.flush()
                    batch.seek(0)
                    self.db.read_csv(f"/proc/self/fd/{batch.fileno()}", header=False, sep=",",
                                     quotechar='"', escapechar='"',
                                     dtype=["INTEGER", "VARCHAR", "VARCHAR", "VARCHAR", "VARCHAR", "BOOLEAN"],
                                     parallel=False).insert_into("inventory")
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        return True

    def pending(self):
        return {Grant(*r[1:]):r[0] for r in self.db.execute("SELECT id,source_type,target_type,object_class,permission FROM inventory WHERE NOT observed").fetchall()}

    def commit(self, ids, *, minutes=0, gap=False):
        if type(minutes) is not int or minutes < 0:
            raise ValueError("elapsed minutes must be a non-negative integer")
        self.db.execute("BEGIN")
        try:
            # Bounded native CSV staging avoids expensive Python-list binding.
            # Staging and all durable updates share this transaction.
            for i in range(0, len(ids), 16384):
                self.db.execute("DELETE FROM staged_ids")
                with os.fdopen(os.memfd_create("escheator-stage", os.MFD_CLOEXEC),
                               "w+", encoding="utf-8", newline="") as batch:
                    csv.writer(batch, lineterminator="\n").writerows(
                        (row_id,) for row_id in ids[i:i+16384])
                    batch.flush()
                    batch.seek(0)
                    self.db.read_csv(f"/proc/self/fd/{batch.fileno()}", header=False, sep=",",
                                     dtype=["INTEGER"], parallel=False).insert_into("staged_ids")
                self.db.execute("UPDATE inventory SET observed=true WHERE id IN (SELECT id FROM staged_ids)")
            if gap:
                self.db.execute("UPDATE cycle_state SET gaps=gaps+1")
            completed = False
            if minutes and not gap:
                s = self.state()
                if minutes >= s["remaining"]:
                    self.db.execute("DELETE FROM last_review")
                    self.db.execute("INSERT INTO last_review SELECT id FROM inventory WHERE NOT observed")
                    self.db.execute("UPDATE cycle_state SET review_cycle=cycle, review_gaps=gaps, cycle=cycle+1, remaining=retention, gaps=0")
                    self.db.execute("UPDATE inventory SET observed=false")
                    completed = True
                else:
                    self.db.execute("UPDATE cycle_state SET remaining=remaining-?", [minutes])
            self.db.execute("COMMIT")
            return completed
        except BaseException:
            self.db.execute("ROLLBACK")
            raise

    def summary(self):
        state = self.state()
        total, used = self.db.execute("SELECT count(*), count(*) FILTER (WHERE observed) FROM inventory").fetchone()
        reviewed = self.db.execute("SELECT count(*) FROM last_review").fetchone()[0]
        sample = self.db.execute("SELECT source_type,target_type,object_class,permission FROM inventory JOIN last_review USING (id) ORDER BY id LIMIT 100").fetchall()
        return {"version":VERSION, "cycle":state, "inventory_count":total, "observed_count":used,
                "pending_count":total-used, "last_review_count":reviewed,
                "last_review_sample":[Grant(*g)._asdict() for g in sample],
                "last_review_sample_limit":100, "last_review_status":"not_observed" if state["review_cycle"] is not None else "not_run",
                "coverage_qualified":False, "dormant_confirmed":0, "automatic_remediation":False}


class Tracker:
    def __init__(self, store):
        self.store = store
        self.pending = store.pending()
        self.dirty = []
        self.health = Counter({k: 0 for k in ("stdout_bytes", "json_records", "framing_invalid",
            "invalid_events", "nonpositive_records", "decoded_positive_grants",
            "first_observations", "unmatched_or_repeat_grants")})

    def activity(self, event):
        self.health["json_records"] += 1
        try:
            grants = positive_grants(event)
        except (ValueError, UnicodeError, RecursionError):
            self.health["invalid_events"] += 1
            return
        if not grants:
            self.health["nonpositive_records"] += 1
        self.health["decoded_positive_grants"] += len(grants)
        for g in grants:
            target = self.pending.pop(g, None)
            if target is not None:
                self.dirty.append(target)
                self.health["first_observations"] += 1
            else:
                self.health["unmatched_or_repeat_grants"] += 1

    def flush(self, *, minutes=0, gap=False):
        completed = self.store.commit(self.dirty, minutes=minutes, gap=gap)
        self.dirty.clear()
        if completed:
            self.pending = self.store.pending()
        return completed


class MinuteClock:
    """Count complete monotonic minutes, retaining the fractional remainder between checkpoints."""
    def __init__(self, now):
        self.start = now

    def elapsed(self, now):
        return int((now - self.start) // MINUTE_SECONDS)

    def advance(self, minutes):
        self.start += minutes * MINUTE_SECONDS

    def reset(self, now):
        self.start = now


class Framer:
    def __init__(self):
        self.buffer = b""
        self.discard = False
        self.invalid = 0

    def feed(self, chunk):
        pieces = chunk.split(b"\n")
        for i, piece in enumerate(pieces):
            part = piece + (b"\n" if i < len(pieces)-1 else b"")
            if self.discard:
                if part.endswith(b"\n"):
                    self.discard = False
                continue
            if len(self.buffer) + len(part) > MAX_LINE:
                self.invalid += 1
                self.buffer = b""
                self.discard = not part.endswith(b"\n")
                continue
            self.buffer += part
            if self.buffer.endswith(b"\n"):
                line, self.buffer = self.buffer, b""
                try:
                    if line.strip():
                        yield json.loads(line)
                except (ValueError, UnicodeError, RecursionError):
                    self.invalid += 1


def atomic_summary(path, summary):
    data = json.dumps(summary, indent=2, sort_keys=True) + "\n"
    temp = path.with_name("." + path.name + "." + uuid.uuid4().hex)
    try:
        with temp.open("x", encoding="utf-8") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)


def publish(store, tracker, directory, mode, metadata=None):
    s = store.summary()
    s.update({"mode":mode, "metadata":metadata or {"synthetic":True}, "health_this_process":dict(tracker.health),
              "coverage_reason":"audited grants only; missing activity cannot prove dormancy",
              "published_utc":dt.datetime.now(dt.timezone.utc).isoformat()})
    atomic_summary(directory/"summary.json", s)
    print(json.dumps({k:v for k,v in s.items() if k != "last_review_sample"},sort_keys=True), flush=True)
    return s


def signal_stop(*_):
    global STOP
    STOP = True


def startup_step(stage, operation, *args):
    """Report bounded startup progress without logging policy contents or raw events."""
    started = time.monotonic()
    print(json.dumps({"event": "startup_stage", "stage": stage, "status": "started"}), flush=True)
    value = operation(*args)
    print(json.dumps({"event": "startup_stage", "stage": stage, "status": "completed",
                      "elapsed_seconds": round(time.monotonic() - started, 3)}), flush=True)
    return value


def live(cfg, directory, control_socket=None):
    if os.geteuid() != 0:
        raise RuntimeError("live mode requires an approved privileged collector environment")
    initial = startup_step("host_guard", host_guard)
    image = startup_step("collector_identity", collector_identity, cfg)
    policy_hash = startup_step("policy_digest", policy_digest)
    grants = startup_step("inventory", inventory, cfg, initial["booleans"])
    print(json.dumps({"event": "inventory_ready", "inventory_count": len(grants)}), flush=True)
    if startup_step("verify_host_guard", host_guard) != initial or startup_step("verify_policy_digest", policy_digest) != policy_hash:
        raise RuntimeError("policy changed while inventory was built")
    retention = parse_period(cfg.retention_period)
    generation = digest([VERSION, STATE_VERSION, initial["host"], initial["booleans"], policy_hash, image, sorted(cfg.source_types), retention])
    session = (digest(initial["boot"]), initial["policyload"])
    if STOP:
        return
    store = startup_step("open_store", Store, directory/"escheator.duckdb")
    child = None
    control = None
    sel = selectors.DefaultSelector()
    try:
        startup_step("initialise_store", store.initialise, generation, grants, retention, session)
        tracker = startup_step("initialise_tracker", Tracker, store)
        import duckdb
        import setools
        metadata = {"kernel":platform.release(),"architecture":platform.machine(),
                    "python":platform.python_version(),"duckdb":duckdb.__version__,
                    "setools":getattr(setools,"__version__","unknown"),
                    "source_types":list(cfg.source_types),"retention_period":cfg.retention_period,"retention_minutes":retention,"policy_sha256":policy_hash,
                    "policyload":initial["policyload"],"boolean_count":len(initial["booleans"]),
                    "boolean_sha256":digest(initial["booleans"]),"gadget_ref":cfg.gadget,
                    "collector_identity_sha256":image,"inventory_semantics":"enabled ordinary TE allow tuples; not full-context effective access"}
        del grants
        # A local, approved image only. No stack capture and no automatic mounts.
        args = collector_args(cfg)
        if STOP:
            return
        child = subprocess.Popen(args,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,start_new_session=True)
        assert child.stdout is not None
        sel.register(child.stdout, selectors.EVENT_READ)
        framer = Framer()
        # Monotonic time excludes system suspend on Linux. Discard partial minute on restart.
        clock = MinuteClock(time.monotonic())
        last_checkpoint = time.monotonic()
        last_invalid = 0
        published = publish(store, tracker, directory, "live_audited_only", metadata)
        if control_socket is not None:
            from control import ControlServer, handle_request
            control = ControlServer(control_socket, lambda raw: handle_request(raw, store, cfg, published)).__enter__()
        while not STOP:
            ready = sel.select(timeout=.1 if control else 1)
            if ready:
                chunk = os.read(child.stdout.fileno(), MAX_LINE)
                if not chunk:
                    raise RuntimeError("Gadget stdout closed; monitoring interrupted")
                tracker.health["stdout_bytes"] += len(chunk)
                for event in framer.feed(chunk):
                    tracker.activity(event)
                tracker.health["framing_invalid"] = framer.invalid
            if child.poll() is not None:
                raise RuntimeError("Gadget stopped; monitoring interrupted")
            now = time.monotonic()
            minutes = clock.elapsed(now)
            if now-last_checkpoint >= cfg.checkpoint_seconds or minutes:
                if host_guard() != initial:
                    # Do not commit any unverified-generation evidence from this batch.
                    raise RuntimeError("policy/enforcement changed; restart observation")
                bad = framer.invalid + tracker.health["invalid_events"]
                gap = bad != last_invalid
                completed = tracker.flush(minutes=minutes, gap=gap)
                # Never distribute a late batch over multiple cycles. Its events belong to the
                # ending cycle; discard excess elapsed time at renewal or on a gap.
                if gap or completed:
                    clock.reset(now)
                else:
                    clock.advance(minutes)
                last_invalid = bad
                last_checkpoint = now
                if completed:
                    print(json.dumps({"event":"retention_cycle_complete","status":"not_observed","coverage_qualified":False}),flush=True)
                published = publish(store, tracker, directory, "live_audited_only", metadata)
            if control is not None:
                control.poll()
        if child.poll() is not None or host_guard() != initial:
            raise RuntimeError("policy/enforcement changed or Gadget stopped during shutdown")
        # Shutdown is a gap; discard unfinished partial minute, retain verified positives.
        tracker.flush(gap=True)
        publish(store, tracker, directory, "live_stopped", metadata)
    except Exception:
        # The uncommitted batch is deliberately discarded. Report only durable state.
        if store.state() is not None:
            summary = store.summary()
            summary.update({"mode":"live_interrupted","coverage_qualified":False,"metadata":locals().get("metadata",{}),
                            "published_utc":dt.datetime.now(dt.timezone.utc).isoformat()})
            atomic_summary(directory/"summary.json", summary)
        raise
    finally:
        if control is not None:
            control.close()
        sel.close()
        if child is not None:
            if child.poll() is None:
                try:
                    os.killpg(child.pid, signal.SIGINT)
                except ProcessLookupError:
                    pass
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(child.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    child.wait(timeout=5)
            if child.stdout is not None:
                child.stdout.close()
        store.close()


def demo(directory):
    """Synthetic demonstration. Refuse existing live state by choosing a separate directory."""
    grants = {Grant("demo_t","demo_data_t","file",p) for p in ("read","write","getattr")}
    store = Store(directory/"demo.duckdb")
    try:
        store.initialise("synthetic-demo-"+uuid.uuid4().hex, grants, 2)
        tracker = Tracker(store)
        event = {"result":0,"denied":0,"requested":3,"audited":1,
                 "requested_unknown":0,"denied_unknown":0,"audited_unknown":0,
                 "requested_perms":"read write","audited_perms":"read",
                 "scontext":"system_u:system_r:demo_t:s0","tcontext":"system_u:object_r:demo_data_t:s0","tclass":"file"}
        tracker.activity(event)
        tracker.activity(event)
        tracker.flush(minutes=1)
        tracker.flush(minutes=1)
        publish(store,tracker,directory,"synthetic_demo")
    finally:
        store.close()


def evidence(directory, output):
    # Snapshot is atomically published; never open a concurrently written DuckDB file.
    raw = (directory/"summary.json").read_bytes()
    if len(raw) > 1024*1024:
        raise ValueError("summary too large")
    json.loads(raw)
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path = output/("Escheator-PoC-evidence-"+stamp+"-"+uuid.uuid4().hex[:8]+".zip")
    with path.open("xb") as f:
        with zipfile.ZipFile(f,"w",zipfile.ZIP_DEFLATED) as z:
            z.writestr("summary.json",raw)
            z.writestr("sha256.txt",hashlib.sha256(raw).hexdigest()+"  summary.json\n")
        if os.geteuid()==0 and os.environ.get("SUDO_UID","").isdigit() and os.environ.get("SUDO_GID","").isdigit():
            os.fchown(f.fileno(),int(os.environ["SUDO_UID"]),int(os.environ["SUDO_GID"]))
    print(path.resolve())


def load_config(path):
    try:
        import tomllib
    except ImportError:
        import tomli as tomllib
    with path.open("rb") as f:
        cfg = tomllib.load(f)
    unknown = set(cfg) - {"retention_period","source_types","max_grants","checkpoint_seconds","gadget"}
    if unknown:
        message = "unknown configuration fields: " + ", ".join(sorted(unknown))
        if "retention_days" in unknown:
            message += "; replace retention_days = 90 with retention_period = \"90d\" (adjust the number as needed)"
        raise ValueError(message)
    if not isinstance(cfg.get("source_types"),list):
        raise ValueError("source_types must be a list")
    return RetentionPolicy(cfg.get("retention_period"),tuple(cfg["source_types"]),
                           cfg.get("max_grants",250000),cfg.get("checkpoint_seconds",30),
                           cfg.get("gadget",DEFAULT_GADGET))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=Path("escheator.toml"))
    parser.add_argument("--state-dir",type=Path, required=True)
    parser.add_argument("--control-socket", type=Path, help="optional private live control endpoint")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--live",action="store_true")
    mode.add_argument("--demo",action="store_true")
    mode.add_argument("--evidence",type=Path,metavar="OUTPUT_DIR")
    args = parser.parse_args()
    if args.control_socket is not None and not args.live:
        parser.error("--control-socket requires --live")
    os.umask(0o077)
    signal.signal(signal.SIGTERM,signal_stop)
    signal.signal(signal.SIGINT,signal_stop)
    try:
        if args.evidence:
            evidence(args.state_dir,args.evidence)
        else:
            args.state_dir.mkdir(mode=0o700,parents=True,exist_ok=True)
            if (args.state_dir.stat().st_mode & 0o077) != 0:
                raise ValueError("state directory must be private (mode 0700)")
            with (args.state_dir/"writer.lock").open("a") as lock:
                fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                if args.demo:
                    if (args.state_dir/"escheator.duckdb").exists():
                        raise ValueError("use a separate directory for synthetic demo")
                    demo(args.state_dir)
                else:
                    if (args.state_dir/"demo.duckdb").exists():
                        raise ValueError("use a separate directory for live monitoring")
                    try:
                        # Publish a preflight status, not a stale report from a previous run.
                        atomic_summary(args.state_dir/"summary.json", {"version":VERSION,
                            "mode":"live_preflight", "coverage_qualified":False, "automatic_remediation":False})
                        live(load_config(args.config),args.state_dir,args.control_socket)
                    except Exception as exc:
                        current = json.loads((args.state_dir/"summary.json").read_text())
                        current.update({"mode":"live_interrupted", "error_type":type(exc).__name__, "error_detail":str(exc)[:300],
                                        "coverage_qualified":False, "automatic_remediation":False})
                        atomic_summary(args.state_dir/"summary.json",current)
                        raise
    except Exception as exc:
        # Never log raw event data or external command stdout.
        print(json.dumps({"event":"escheator_error","type":type(exc).__name__,"detail":str(exc)[:300]}),file=sys.stderr,flush=True)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
