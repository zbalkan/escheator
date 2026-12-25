# Validation record — Escheator v0.1

Host: Debian GNU/Linux 13, Linux 6.18.64 x86_64, Python 3.12.16; DuckDB 1.5.6 installed in an isolated temporary dependency directory for local validation.

- 17 unit/integration tests passed, including a real DuckDB multi-chunk 9,000-grant inventory and 8,500 dirty-ID update, restart, duplicate suppression, countdown/renewal, unknown/malformed input and a synthetic child-process NDJSON stream with graceful shutdown.
- Python source compiled successfully.
- Synthetic demonstration generated two unobserved candidates from three fixture grants; the next cycle restored the full candidate set. Zero confirmed dormant.
- Blocked live preflight on an unprivileged non-SELinux test host exited nonzero while generating an exportable interruption report.
- systemd-analyze verify exited 0 after substituting the available local Python executable for the deployment-specific path in a temporary copy. Actual service execution, its privilege restrictions and RHEL image-store compatibility were not tested.
- No live RHEL/SETools/Gadget qualification was performed. Python 3.9 compatibility is a design target, not a tested runtime.
- No code, packages, SELinux policy or configuration was deployed to the user's host; no repository or upstream change was made.
