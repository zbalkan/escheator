# Validation record — Escheator v0.1

Host: Debian GNU/Linux 13, Linux 6.18.64 x86_64, Python 3.12.16; DuckDB 1.5.6 installed in an isolated temporary dependency directory for local validation.

- 17 unit/integration tests passed, including a real DuckDB multi-chunk 9,000-grant inventory and 8,500 dirty-ID update, restart, duplicate suppression, countdown/renewal, unknown/malformed input and a synthetic child-process NDJSON stream with graceful shutdown.
- Python source compiled successfully.
- Synthetic demonstration generated two unobserved candidates from three fixture grants; the next cycle restored the full candidate set. Zero confirmed dormant.
- Blocked live preflight on an unprivileged non-SELinux test host exited nonzero while generating an exportable interruption report.
- systemd-analyze verify exited 0 after substituting the available local Python executable for the deployment-specific path in a temporary copy. Actual service execution, its privilege restrictions and RHEL image-store compatibility were not tested.
- No live RHEL/SETools/Gadget qualification was performed. Python 3.9 compatibility is a design target, not a tested runtime.
- No code, packages, SELinux policy or configuration was deployed to the user's host; no repository or upstream change was made.

## Retention-duration PoC validation — 2026-12-26

Python 3.12.16, DuckDB 1.5.6, Debian test environment. The quick suite ran 45 tests: 41 passed, three offline distribution-policy tests and the opt-in real-minute simulation were skipped. Python compilation and systemd unit syntax verification passed. The suite includes an intentional two-second synthetic collector delay, real DuckDB legacy-schema migration, canonical-duration equivalence, checkpoint drift, large elapsed intervals, verified reboot continuity, same-boot reload and different-host invalidation, and interruption on detected shutdown drift.

The real-minute test runs separately in each CI job with a synthetic NDJSON child. A development run completed in 60.8 seconds; the final branch must pass the matrix independently. The older section above remains the original validation record. Distribution test results are recorded by GitHub Actions, not inferred from the local run. Neither the local tests nor container CI exercise live SELinux authorisations or an attached Gadget.


## Live VM CI investigation — 2026-12-26

The [first Fedora live run](https://github.com/zbalkan/escheator/actions/runs/51930641422) stopped at collector-option preflight. The [second Fedora live run](https://github.com/zbalkan/escheator/actions/runs/51931623156) passed guest preparation and local Gadget option checks, but the first observation phase hit its cooperative deadline before it published any summary. Its [evidence archive](https://github.com/zbalkan/escheator/actions/runs/51931623156/artifacts/17906277823) recorded 577.073 seconds elapsed, 514.109 seconds observer CPU, no initial/target/final snapshot, and SELinux still enforcing. QEMU used TCG software emulation. The evidence does not establish where startup CPU time was spent, successful Gadget attachment, or positive activity. The follow-up implementation caches source-symbol membership and records startup stage timings to isolate the bottleneck without changing accounting, enforcement, or retention semantics.

The [third live run](https://github.com/zbalkan/escheator/actions/runs/51936383904) measured 20.543 seconds for inventory construction, 11.825 seconds for collector identity and 376.864 seconds for database initialisation on the TCG guest. The experiment again hit its deadline before starting observation (412.238 seconds total). Both jobs in its [Fedora-family matrix](https://github.com/zbalkan/escheator/actions/runs/51936383882) passed, including independently checked 41,785-grant Fedora and 46,441-grant CentOS inventories. The next revision replaces the Python per-value inventory bindings with bounded in-memory CSV import, preserves transaction boundaries and adds a 50,000-grant file-backed round trip and a second-batch rollback regression. The live test must be rerun before claiming the bottleneck is resolved.

The first attempt at in-memory CSV import ([matrix run](https://github.com/zbalkan/escheator/actions/runs/51964054287)) failed because DuckDB's Python file-like adapter requires the optional fsspec package. The follow-up uses an anonymous Linux memory file and the native path reader instead of adding a dependency. CI must demonstrate that the native path and transaction interfaces work on both distributions before the live VM is booted.

The [anonymous-memory bulk import run](https://github.com/zbalkan/escheator/actions/runs/51964341004) loaded 42,320 grants in the live VM; database initialisation was 2.015–3.436 seconds for its later phases. All countdown targets were reached, but the third phase rebuilt generation state because the collector identity differed despite unchanged policy, Boolean and boot identity. The review found no observed positive grants. The [archive](https://github.com/zbalkan/escheator/actions/runs/51964341004/artifacts/17919145570) verifies its SHA-256. The subsequent CI-only refactor separates preflight, guest stage logs, independent collector identity testing, SSH and audit counters, and evidence review. It does not change collector identity or relaxation/coverage semantics.
