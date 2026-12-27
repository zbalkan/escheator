# Escheator

**Usage-driven Linux security policy maintenance. Use it or lose it.**

Escheator helps administrators identify potentially unused permissions in SELinux policies. It inventories configured grants, observes their exercise and presents unobserved grants for review after a configurable retention period.

Escheator is currently an experimental, read-only tool for RHEL and Fedora systems. It does not modify SELinux policy, revoke permissions or restore permissions.

> **Important:** Inspektor Gadget's SELinux collector observes audited access decisions, not every authorised operation. A grant reported as `not_observed` is not necessarily unused. Do not use these results alone to remove permissions.

## How it works

```mermaid
flowchart LR
    A["SELinux policy"] --> B["Grant inventory (SETools)"]
    C["Inspektor Gadget"] --> D["Observed activity"]
    B --> E[Escheator]
    D --> E
    E --> F[(DuckDB)]
    F --> G["Reports and escheatorctl"]
```

A grant consists of a source type, target type, object class and permission. At the start of each retention cycle, all grants in the selected scope are candidates for review. Observed successful, audited uses remove matching grants from that cycle's candidate set. At the end of the cycle, Escheator saves the remaining candidates for review and starts a new cycle.

The inventory represents enabled ordinary type-enforcement allow tuples, not all effective access decisions. SELinux constraints, extended permissions, MLS/MCS and userspace object managers are not fully represented.

## Installation

### Requirements

- RHEL or Fedora with SELinux enforcing and Python 3.9 or later.
- Distribution-compatible SETools and SELinux libraries, including `getsebool`.
- A trusted local Inspektor Gadget (`ig`) installation and a reviewed local `trace_selinux` image available to the observer.
- DuckDB 1.4 or later within the 1.x series.

Live monitoring requires root or a separately qualified privileged service context. Use an approved Linux lab host first; do not disable SELinux or weaken kernel security settings to make the collector work. Escheator does not automatically install the collector, pull images or change audit policy.

Clone the repository into a trusted directory and run the following from the repository root:

```sh
git clone https://github.com/zbalkan/escheator.git
cd escheator
python3 -m venv --system-site-packages .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -c 'import duckdb, setools; print(duckdb.__version__, setools.__version__)'
```

Install the distribution's supported SETools packages if the import fails. The virtual environment must use a Python interpreter compatible with the distribution bindings.

### Try it without SELinux

A synthetic demonstration requires neither root nor a live collector:

```sh
.venv/bin/python src/escheator.py --demo --state-dir ./demo-state
```

Inspect `demo-state/summary.json`. The demonstration reports three inventory grants and two unobserved grants from the completed cycle. Synthetic and live state directories must remain separate.

## Configuration

Edit [escheator.toml](escheator.toml):

```toml
source_types = ["sshd_t"]
retention_period = "90d"
max_grants = 250000
checkpoint_seconds = 30
gadget = "ghcr.io/inspektor-gadget/gadget/trace_selinux:latest"
```

| Setting | Description |
|---|---|
| `source_types` | One to 32 distinct concrete SELinux subject types. Start with one approved domain. |
| `retention_period` | Positive whole number followed by `d` (days), `h` (hours) or `m` (minutes). Maximum `3650d`. |
| `max_grants` | Maximum inventory size, between 1 and 1,000,000. Narrow the scope if the limit is reached. |
| `checkpoint_seconds` | Checkpoint interval, between 5 and 300 seconds. |
| `gadget` | Trusted local collector image reference. Prefer an administrator-verified immutable digest over a mutable tag. |

### Retention and restarts

Retention counts complete minutes of observer operation, not calendar time. For example, `24h` and `1d` are equivalent. A short period such as `1m` is useful for testing, not for deciding that a permission is unused.

Downtime, system suspend and invalid telemetry intervals do not count towards retention. A restart records a gap and discards the incomplete minute. A reboot can preserve completed minutes only if the host, policy, Boolean state, collector, scope, retention and inventory still match.

Changes to the policy generation, including relevant configuration changes, can restart the cycle and clear the previous review. Export important reports before changing configuration or upgrading the application.

## Running Escheator

### Foreground

```sh
sudo .venv/bin/python src/escheator.py --live --config escheator.toml --state-dir /var/lib/escheator-lab
```

The observer prints periodic JSON summaries and runs until interrupted. It stops on detected policy drift, collector failure or unsuccessful preflight. If it fails, inspect the output and `summary.json` before restarting.

### systemd

The supplied [escheator.service](escheator.service) expects these installation paths:

| Path | Contents |
|---|---|
| `/opt/escheator/src/` | Application modules |
| `/opt/escheator/.venv/` | Python environment and dependencies |
| `/etc/escheator/escheator.toml` | Reviewed configuration |
| `/etc/systemd/system/escheator.service` | Service unit |
| `/var/lib/escheator/` | Persistent state, created by systemd |
| `/run/escheator/control.sock` | Private administration socket |

Stage the application, virtual environment, configuration and unit in administrator-owned locations that are not writable by untrusted users. The example service runs as root; verify compatibility with your local collector installation on a lab host before deployment.

```sh
sudo systemctl daemon-reload
sudo systemctl start escheator
sudo systemctl status escheator
sudo journalctl -u escheator -n 50 --no-pager
```

Stop the service with `sudo systemctl stop escheator`. Enable it at boot only after validating the service in your environment.

## Administration

The read-only `escheatorctl` client communicates with the running service through a private Unix socket:

```sh
sudo /opt/escheator/.venv/bin/python /opt/escheator/src/escheatorctl.py status
```

| Command | Description |
|---|---|
| `status` | Current committed observation and retention summary |
| `health` | Observer and telemetry health |
| `config` | Active configuration |
| `version` | Application and protocol version information |
| `inventory` | Configured grants in scope |
| `activity` | Grants observed in the current cycle |
| `pending` | Grants not yet observed in the current cycle |
| `review` | Unobserved grants from the last completed cycle |
| `export` | Committed report as JSON |

The list commands accept exact filters `--source`, `--target`, `--class` and `--permission`, plus `--limit` (1–256, default 100) and `--offset`. Add `--json` after any command for compact JSON.

```sh
sudo /opt/escheator/.venv/bin/python /opt/escheator/src/escheatorctl.py review --source sshd_t --class file --limit 50 --json
```

Each page reads committed state independently; results can change between pages. Use systemd for service lifecycle management. For a foreground observer, pass `--control-socket` with a path in an existing daemon-owned directory with mode 0700, then use the client's `--socket` option before the command.

## Reports and evidence

Escheator keeps its inventory and cycle state in DuckDB. The atomic `summary.json` report includes inventory size, observed and pending grant counts, retention progress, observation gaps, health counters and up to 100 examples from the latest completed review. The complete latest review remains available through the control interface.

Raw audit records, paths, PIDs and stacks are not retained. Bounded grant samples and host metadata may still be sensitive.

Export the latest report as a dated ZIP containing the summary and its SHA-256 reference:

```sh
sudo .venv/bin/python src/escheator.py --state-dir /var/lib/escheator --evidence .
```

Use the actual state directory if different. The export does not open the active DuckDB database. Review the report before sharing.

### Interpreting results

| Report concept | Meaning |
|---|---|
| Observed | A matching successful audited permission was seen. |
| Pending | No matching activity has yet been observed in the current cycle. |
| `not_observed` | No matching activity was observed during the completed cycle. |
| `coverage_qualified: false` | Full authorisation visibility has not been established. |
| `dormant_confirmed: 0` | No permission is asserted to be definitively dormant. |

An ordinary authorised access can be invisible to the collector even when no loss or error is reported. Use candidate reports alongside workload knowledge, policy review and independent evidence. Production overhead and service isolation must be evaluated in the deployment environment.

## Testing and contributing

Run the unit and functional suite from the repository root:

```sh
PYTHONPATH=src .venv/bin/python -m unittest -v
```

Tests requiring an installed binary SELinux policy use `ESCHEATOR_TEST_POLICY`. The real-minute simulation is opt-in via `ESCHEATOR_REAL_MINUTE=1`. See [GitHub Actions](https://github.com/zbalkan/escheator/actions) for CI results.

On an approved enforcing lab host, with a trusted collector and scoped configuration, run the live integration checker:

```sh
sudo .venv/bin/python src/qualify_live.py --config escheator.toml --output-dir .
```

The checker uses temporary state, exercises retention and restart behaviour and exports a dated qualification ZIP. Normal authorised activity of the selected domain is required. A successful result demonstrates scoped audited observation and accounting, not comprehensive access visibility.

Application code is in [src/](src/), tests in [tests/](tests/) and CI support in [ci/](ci/). Keep changes small, maintain the read-only boundary and add tests for behavioural changes.

## Dependencies and further reading

- [SELinux userspace](https://github.com/SELinuxProject/selinux)
- [SETools](https://github.com/SELinuxProject/setools)
- [Inspektor Gadget — trace_selinux](https://inspektor-gadget.io/docs/latest/gadgets/trace_selinux/)
- [DuckDB Python API](https://duckdb.org/docs/stable/clients/python/dbapi)
