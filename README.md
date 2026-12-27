# Escheator v0.1 — first proof of concept

**Usage-driven Linux security policy maintenance. Use it or lose it.**

Status: experimental, read-only, scoped RHEL PoC. No policy modification or qualified dormancy claim.

## Purpose

This implementation builds on the agreed Escheat taxonomy. A grant is the tuple (source type, target type, object class, permission). Observed activity removes it from the candidate set for the current retention cycle. After the countdown completes, remaining candidates are listed for review and all grants enter a new cycle. Grant identity is immutable, represented by a Python NamedTuple; the inventory and retention state are persisted in DuckDB.

The existing Inspektor Gadget `trace_selinux` image reports audited AVC decisions. It does **not** establish comprehensive positive authorisation coverage. Escheator therefore reports **not_observed**, never confirmed dormant. No automatic or manual escheatment actions are implemented. The previously delivered RHEL P0 Experiment Kit remains the prerequisite and laboratory qualification workflow.

The initial source-type scope is deliberately explicit: expanding all RHEL policy attributes into ordinary concrete grants can consume excessive memory. Within an inventory build, source-symbol membership is intersected with the selected scope once per symbol; rules outside the scope do not require conditional evaluation. Startup stage timings are emitted as bounded JSON diagnostics, without raw policy contents. The example uses `sshd_t`; change it to a concrete, approved domain on your test host. The inventory includes enabled ordinary type-enforcement allow tuples, not proof that all full-context requests are effectively allowed. Extended permissions, userspace object-manager coverage, MLS/MCS and other constraints, policy provenance and generalised revocation are outside v0.1. No universal grant inventory or dormant verdict is claimed.

## Architecture

```mermaid
flowchart TD
    A["Running SELinux policy"] --> B["SETools inventory"]
    C["Inspektor Gadget trace_selinux"] --> D["Positive audited grant decoder"]
    B --> E["Escheator candidate dictionary"]
    D --> E
    F["libselinux policy state"] --> E
    E -->|Batch checkpoints| G[("DuckDB")]
    G --> H["Retention countdown and review"]
    H --> I["journald and summary.json"]
```

One process owns the database. A full, deduplicated scoped inventory remains durable. Pending grants are keyed by identity, mapped to persistent integer IDs; first observations remove candidates in expected O(1) time and stage only dirty IDs. Frequently repeated events do not produce additional database modifications. Dirty IDs and minute countdown transitions are committed atomically. Fresh inventories use bounded anonymous Linux memory-file CSV batches with explicitly typed columns and stable sorted grant IDs, avoiding per-value binding overhead and on-disk temporary inventory files. Generation replacement remains one transaction. The complete pending set is renewed at cycle completion. DuckDB's vectorised scans support periodic summaries; no per-event SQL, sliding window or per-grant timestamp exists.

### Retention semantics

One cohort shares `retention_period`, a positive whole number followed by `d` (days), `h` (hours) or `m` (minutes, not months). The maximum is `3650d`; `90d` is the example default. All values are normalised to minutes: `24h` and `1d` are identical. The previous `retention_days` key is no longer accepted; replace `retention_days = 90` with `retention_period = "90d"` (adjust the number as needed).

The countdown measures complete monotonic minutes of the *running audit-only observer*, excluding system suspend. Late checkpoints account for all complete minutes, preserving the fractional remainder between checkpoints. Malformed/schema-mismatched input invalidates the interval since the last accounted boundary; no elapsed minutes are credited for that interval. At cycle completion, the current evidence batch belongs to the ending cycle. Excess elapsed time is discarded so a delayed checkpoint never manufactures multiple reviews. A stop or restart discards the partial minute and records a gap; there is no calendar or downtime catch-up.

The database stores whole-minute retention and remaining values (cycle-state version 2, `unit: "minutes"` in reports). Existing version-1 state restarts once, rather than silently reinterpreting old day counts. Back up or export any historical report before updating. A changed duration, policy, Boolean state, scope, collector identity, or application/state version restarts the inventory and clears the old review. Equivalent duration strings do not reset it.

Collector identity uses the resolved local OCI manifest digest and the IG executable SHA-256, with the exact collector arguments (including `--host=true`) and IG version. Volatile full inspection metadata is excluded; this identity change resets old live state once. Image provenance and a trusted local installation remain administrator prerequisites. Policy-generation identity is separate from the observation session. On a new boot, the application reconstructs the inventory and can resume completed minutes only if the host identity, policy bytes, Boolean state, collector, scope, retention and exact inventory still match; a reboot remains a gap. A change to the policyload counter within the same boot resets the cycle, even if the policy content returns to its former value. Live endpoint checks remain conservative: on detected drift or collector failure the process stops and discards uncommitted observations. Transient changes, collector loss and buffering cannot be ruled out. Even a gap-free cycle does not qualify coverage: the existing Gadget's input is audited-only and there is no verified kernel loss indicator or readiness handshake. The countdown measures operational observation time, not proven absence of activity.

Reports retain the count and up to 100 example pending grants from the last completed cycle, in addition to the complete last review IDs in DuckDB. Only the latest cycle is retained. The report is replaced atomically. Audit event records, paths, PIDs and stacks are not retained. The IG host flag explicitly includes host events; the configured source types still define the policy scope. It also permits container events at the collector, but container deployment and attribution are outside the PoC. Reports include aggregate stream-byte, parsed-record, rejected-record, nonpositive-record and positive-grant counters, without retaining raw events. The positive decoder requires resolved permission names, consistent bitmasks, successful result, no denied bits and non-truncated full contexts. Schema drift is rejected, not silently mapped.

## 1. Laboratory prerequisites

- RHEL with SELinux enforcing, Python 3.9+ (design target; runtime locally tested on Python 3.12).
- OS-compatible SETools and libselinux Python/library packages, `getsebool`, existing trusted `ig` binary, existing reviewed local `trace_selinux` image visible to the root service.
- DuckDB Python package 1.4 or later within the 1.x series; Python 3.9/3.10 also needs tomli. Install only in a dedicated virtual environment and use your approved package source. The tool does not install packages, pull gadget images or loosen kernel settings.
- Root (or a separately qualified privileged service context), since the PoC runs an observer which may need privileged kernel instrumentation. Keep the system's normal enforcing mode, default audit configuration, gadget signature checks and kernel protections unchanged.

First run the separate RHEL P0 Experiment Kit. Capture and review its evidence before enabling Escheator against a host workload. Do not run full SELinux regression suites or change policy on production systems for the sake of this experiment.

### Local installation for testing

Extract the ZIP into a trusted directory. Use a RHEL Python interpreter that can import the distro SETools bindings. For example, from the extracted directory:

```sh
python3 -m venv --system-site-packages .venv
```

```sh
.venv/bin/python -m pip install -r requirements.txt
```

Check dependencies:

```sh
.venv/bin/python -c 'import duckdb, setools; print(duckdb.__version__, setools.__version__)'
```

Use the distribution's supported SETools packages if the import fails. The application does not install it or replace system libraries. Pin the exact versions you have qualified for production; requirements.txt is for the initial experiment.

### Synthetic demonstration (no SELinux or root required)

```sh
.venv/bin/python src/escheator.py --demo --state-dir ./demo-state
```

The example contains read, write and getattr, observes read twice, and advances two synthetic minutes. The report must show 3 inventory grants, 2 not-observed candidates in the completed cycle, 3 pending grants in the new cycle, and 0 confirmed dormant. The synthetic and live database paths are explicitly separated.

Run the included tests:

```sh
PYTHONPATH=src .venv/bin/python -m unittest -v
```

### RHEL foreground experiment

Edit `escheator.toml`, select one or a few concrete approved subject types, and set `retention_period`. A short value such as `"1m"` exercises the countdown quickly but is not evidence that a grant is unnecessary. Keep max_grants bounded and start with a single domain. Select a reviewed, preferably immutable local gadget reference. The runner verifies required local/no-auto-mount options and attempts local metadata inspection; the preflight stops if this is unsupported.

```sh
sudo .venv/bin/python src/escheator.py --live --config escheator.toml --state-dir /var/lib/escheator-lab
```

This process runs until interrupted. It prints a JSON health summary after each checkpoint. A lab result can be useful before a full retention cycle expires: inspect inventory_count, observed_count, pending_count, malformed record count and coverage state.

If the prerequisites fail, the service exits nonzero and the state directory's summary records a preflight/interruption status. Do not bypass the host controls to make the experiment pass. Use the existing P0 kit for more detailed compatibility diagnostics. A missing readiness signal, silence or zero events is not a successful coverage qualification.

### Automated live qualification (before a production pilot)

On an approved enforcing RHEL or Fedora lab VM, complete the P0 prerequisite checks, stage the trusted local collector and select one approved concrete subject type in `escheator.toml`. Use the same reviewed Python environment and local Gadget as the foreground experiment. The qualification runner uses temporary, private state and does not change the supplied configuration or any real service database. Run it from the trusted, administrator-owned checkout:

```sh
sudo .venv/bin/python src/qualify_live.py --config escheator.toml --output-dir .
```

The controller runs three consecutive phases against the normal approved workload: a full `1m` cycle; the first minute of a separate `2m` cycle followed by a graceful stop; and a restart of the same observer and database to complete the remaining minute. It checks inventory arithmetic, cycle renewal, retained observations, unchanged policy/session identity and the recorded interruption gap. It neither generates traffic nor changes policy, enforcement, audit settings or collector verification. Use normal authorised activity of the chosen domain during the run. The default cooperative deadline is 180 seconds per phase (adjustable from 90 to 900 seconds); a hung kernel or native call can prevent timely shutdown. The runner requests orderly stop and does not override existing security controls. Ctrl+C requests cancellation and exports available evidence when the observer returns.

The runner creates a single private, UTC-dated `Escheator-Live-Qualification-*.zip` with `qualification.json` and a SHA-256 reference, including initial/target/final reports, source/config hashes, phase timing and cumulative CPU-time deltas for the observer and waited children. Timing is sampled at report publication and CPU time is diagnostic, not a workload-overhead benchmark. It does not retain raw AVC records or the policy database. Review the bounded grant samples and metadata before uploading. The temporary experiment state is discarded after the archive is produced.

Exit zero requires both successful accounting checks and at least one positively observed grant in a completed cycle. Exit nonzero still exports evidence for preflight failure, deadline, accounting failure or no positive observations. Even a successful run remains **audited-only**, not evidence of comprehensive coverage or confirmed dormancy. A systemd-service pilot, a real reboot experiment, and a separate controlled performance comparison remain independent gates.

The qualification controller's fixture tests (`PYTHONPATH=src python3 -m unittest -v tests.test_qualify_live`) run without SELinux or root and are included in Fedora-family CI; those tests do not represent live qualification.

### systemd deployment (after the foreground experiment is qualified)

An example unit is included. Stage the reviewed code and dependencies in an administrator-owned, non-writable directory such as /opt/escheator, preserving the `src/` directory, create its virtual environment there using the same interpreter, install the reviewed configuration at /etc/escheator/escheator.toml, and place the unit at /etc/systemd/system/escheator.service. The installed files, interpreter and unit must be root-owned and not writable by the service's untrusted users. The unit defaults to root for the lab and applies basic systemd restrictions; these restrictions may be incompatible with a particular Gadget local image store or runtime. Qualify the exact unit on your lab host; if it fails, report the failure rather than disabling SELinux or changing security settings. A production-ready least-privilege service policy is deferred.

Run these separate commands after staging and administrator review:

```sh
sudo systemctl daemon-reload
```

```sh
sudo systemctl start escheator.service
```

```sh
sudo journalctl -u escheator.service -n 50 --no-pager
```

Do not enable the service at boot until the approved pilot is stable. Roll back simply by stopping the service; there are no Escheator policy changes to revert.

```sh
sudo systemctl stop escheator.service
```

## 2. Evidence package

From the repository root (or use the installed interpreter and script), generate a single dated ZIP of the last atomic report while the service is running:

```sh
sudo .venv/bin/python src/escheator.py --state-dir /var/lib/escheator --evidence .
```

For the foreground experiment use /var/lib/escheator-lab instead, or ./demo-state for the synthetic demo (no sudo needed). The command exports only summary.json and its SHA-256 reference into a new UTC-dated ZIP. It does not open the actively written DuckDB file. When run via sudo it attempts to return the archive to the invoking user. The report contains bounded grant samples, scope and runtime metadata, and may expose security-policy type names. Review before sharing. The separate RHEL P0 experiment suite provides richer per-trial compatibility/performance evidence.

## 3. Local validation and outstanding tests

The included unit and simulated integration tests cover schema and positive-only decoding, malformed framing, inventory expansion and conditions, configuration validation, canonical minute countdowns, delayed checkpoints, duplicate observations, persistence, legacy state migration, generation reset, restart and reboot handling, gap handling, synchronised synthetic collector shutdown and dated evidence export. The simulated collector emits only fixture NDJSON. See the Actions runs for current CI results. This is not a real kernel or Gadget test.

RHEL deployment, pinned local Gadget image compatibility, distro SETools version, exact positive-event schema, actual overhead, trace loss, kernel cache-hit coverage and readiness remain unqualified. The current detector never marks a grant dormant. Candidate reporting at the end of a retention cycle is explicitly a list of unobserved permissions within an audited-only subset. Before a production pilot, establish acceptable overhead, rollback and service isolation in a lab; collect production observation only with administrative approval.

## 4. Upstream direction

Implementations should remain small and reviewable. The standalone experiment is intentionally not an upstream patch. If it proves useful, discuss integration with SELinux maintainers; the current DuckDB and Inspektor Gadget dependencies may need review. The previous v0.1 architecture specification is retained as historical design context; this PoC replaces its SQLite, per-grant last-use timestamps and deadline indexes with DuckDB, positive candidate removal and shared retention countdowns.

Sources:
- [Inspektor Gadget trace_selinux](https://inspektor-gadget.io/docs/latest/gadgets/trace_selinux/).
- [SETools repository](https://github.com/SELinuxProject/setools), including TE rule expansion and conditional evaluation.
- [DuckDB Python API](https://duckdb.org/docs/stable/clients/python/dbapi).
- [SELinux userspace contributing guide](https://github.com/SELinuxProject/selinux/blob/main/CONTRIBUTING.md).

No licensing decision is imposed in this experimental bundle; choose an appropriate GPL-compatible licence with the maintainers before publication or upstream submission.

## 5. CI qualification

GitHub Actions runs on Fedora 44 and CentOS Stream 9 userlands using ordinary,
unprivileged job containers. Each matrix job installs the distro SETools and
targeted policy, executes the unit and CLI functional suites, exercises the
real compiled policy **offline**, runs a real 60-second retention cycle using a synthetic collector and checks the systemd unit syntax. CI must
not attach eBPF to the host, change SELinux state, load policy or use privileged
containers. The simulated collector tests do not represent real Gadget
qualification. A dedicated enforcing RHEL or Fedora VM remains necessary for
live tests. No production deployment is performed by CI.

The real-minute simulation is opt-in locally: `ESCHEATOR_REAL_MINUTE=1 PYTHONPATH=src .venv/bin/python -m unittest -v tests.test_escheator.SimulatedObserverTests.test_real_minute_simulated_collector`. CI enables it explicitly.

Outside CI, the packaged-policy tests run only if `ESCHEATOR_TEST_POLICY` is set
to the path of a compatible binary targeted policy. The workflow explicitly
requires that file and fails if it is missing; the dependency imports also
fail if DuckDB or SETools is unavailable.

### Specification-driven tests

The current read-only PoC contract is the retention and inventory specification above. The original qualification IDs below provide traceability; the earlier timestamp/SQLite design is not the oracle for the current cohort algorithm. Passing a row is evidence for its listed scope, not full qualification of the historical requirement.

| Qualification | Executable checks | Boundary |
|---|---|---|
| Q01–Q02, FR-02 | `UnitTests`, `PackagedPolicyTests`: bounded expansion, conditions, scope, independent SETools query | Ordinary enabled TE allow tuples only |
| Q03–Q04, FR-04/06 | `UnitTests`, `CohortContractTests`: explicit positive audited subset, denial, permissive-only result, malformed input, each grant identity component | Real attachment and independent authorised activity need the VM; all authorisation coverage remains unqualified |
| Q05, Q12, FR-06/12 | `PersistenceTests`, `SimulatedObserverTests`: same-generation restart, boot and host changes, reload, duration equivalence, legacy migration | Real reboot not yet exercised; no reclamation implementation |
| Q06, FR-05/07, NFR-02/03 | `CohortContractTests`: independent set-based reference evaluator with fixed seeds, repeat observations, mixed positive and non-positive evidence, renewal, long checkpoints, gaps, full review and bounded sample | Cohort accounting, not per-grant sliding inactivity; not a performance benchmark |
| Q07–Q08, NFR-05/08 | `MemoryStoreTests`, `CohortContractTests`, `PublicCLITests`, `QualificationTests`: real SQL rollback, retry, single-writer lock, gap accounting, rejection of contradictory qualification snapshots | Not a power-loss durability or kernel loss test |
| FR-08, NFR-01/04 | `PublicCLITests`, `CohortContractTests`: report arithmetic, evidence export, no dormant or remediation claims, bounded candidate sample | No raw telemetry retained in the output; no policy edits |
| Q09–Q11, Q13–Q14 | Follow-on qualification | Rare workload paths, actual remediation and recovery, full service isolation, operational overhead remain outside these tests |

Use the actual DuckDB `:memory:` connection for the fast SQL/state-machine tests. Do not mock query results to make the accounting pass. File-backed persistence and migrations retain real files across close/reopen; CLI tests invoke the real executable. The simulated observer still uses a real child process emitting fixture NDJSON. The real-minute simulation is deliberately retained as an explicit wall-clock check. The reference model is independent of database IDs, SQL and the decoder. Its assertions compare complete grant identities and published results rather than only counts.


## Disposable VM CI (live qualification)

The live workflow has four independent jobs: shell/controller contract checks, native DuckDB preflight, the enforcing guest, and an independent evidence-review job. The stateful guest remains on one runner so that the restart test preserves the same database, boot and policy. Short numbered host scripts and separate guest scripts expose image verification, boot/readiness, dependency installation, kernel checks, binary verification, image verification, the audit-only fixture, collector identity stability, observation, independent audit counters, evidence collection and cleanup as separately named Actions steps. Each stage adds its own log to the evidence artifact. The identity check may fail independently; the observation phase still runs if its prerequisites passed. The review job runs even after a guest failure, verifies the archive digest, compares restart state and reports positive activity separately. No pass criteria are relaxed. SSH workload logs contain only attempt outcomes, and the audit log diagnostic counts the lab fixture without exporting individual records.

The separate `Live SELinux VM qualification` workflow on `test/live-vm-ci` boots a pinned Fedora 44 cloud image in QEMU using KVM when accessible, otherwise software emulation. The standard Fedora-family matrix remains unprivileged and exercises synthetic collectors. The VM job requires actual enforcing SELinux, the audited AVC tracepoint, BTF, readable permission symbols and successful verification of the released IG binary and local gadget image. It does not instrument the GitHub runner kernel or mount its checkout in the guest. The only guest SSH forwarding is bound to the runner loopback interface and uses an ephemeral key.

The guest verifies the actual SSH listener type and uses a narrowly scoped audit-only fixture for an already-allowed SSH TCP accept and public-key read. SSH connections explicitly disable multiplexing. Independent audit evidence must contain at least one successful fixture permission; its absence fails the live job. The fixture is installed before observation, with no new `allow` rule, and discarded with the guest. Routine authorised SSH sessions supply positive activity. No enforcement mode or kernel security setting is relaxed. The runner must actually finish the three qualification phases with positive observations to pass; a preflight failure, silence or incomplete cycle is reported as failure, not simulation success. The Actions artifact preserves the qualification ZIP and setup diagnostics even when the experiment fails. A successful test demonstrates live integration on this pinned guest configuration, not comprehensive coverage on arbitrary production hosts.

## Local control interface

The local control interface is read-only and uses a versioned newline-delimited JSON protocol over a Unix socket. Behavioural contracts are covered by `tests/test_control.py` and the live qualification tests. Install `control.py` and `escheatorctl.py` alongside `escheator.py` in the trusted `src/` application directory. The systemd unit creates `/run/escheator` with mode 0700 and exposes its private control socket after the initial committed snapshot. Invoke the CLI with `sudo /opt/escheator/.venv/bin/python /opt/escheator/src/escheatorctl.py status` (or install a root-owned executable wrapper named `escheatorctl`). `inventory`, `activity`, `pending` and `review` support exact filters, `--limit`, and `--offset`; `health`, `config`, `version` and `export` report committed data. `--json` after a command selects compact JSON. Use `systemctl` for lifecycle management. No policy mutation is exposed. A manual foreground invocation may opt in with `--control-socket /path/to/private/control.sock`; the parent must already exist and be daemon-owned with mode 0700. Remove stale endpoints only after confirming that the corresponding daemon is stopped. Each list page reads committed state independently (default 100, maximum 256 entries); pages may change between checkpoints. `review` lists previously unobserved grants, not confirmed dormant privileges. The socket is owner-only (0600), with at most eight active peers, a 4 KiB request limit, a 1 MiB response limit and a five-second peer lifetime. The CLI fails if the daemon is unavailable; JSON export is to stdout, while the existing evidence ZIP command remains separate. Live CI exercises the CLI in each observer phase using `src/qualify_live.py --control-check`.

### Audited versus ordinary telemetry experiment

The disposable VM CI additionally exercises the same already-authorised SSH TCP accept tuple in three consecutive windows using a single local Gadget instance. Twelve successful loopback SSH banner reads per window are independently witnessed by bounded audit-log offsets. The first and last windows use the existing audit-only test fixture; the middle restores the original audit policy by removing only that fixture. The fixture is restored in a `finally` block. No allow rule, enforcing mode, or production workload is changed. The experiment exposes counts, not raw records. An observed mismatch, failed or confounded workload, audit rotation/loss, or decoder failure does not qualify coverage. The independent review recomputes the verdict. Equal audited counts establish delivery only for this bounded workload; an ordinary operation absent from both streams demonstrates the audit-only visibility limitation, not dormancy. No cache-hit completeness or universal coverage claim is made.
