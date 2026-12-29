# WEM Reproducible Deployment Contract (0.4.0-mvp4)

Status: implementation record for laboratory/integration qualification.
**NOT PRODUCTION QUALIFIED. PRODUCTION_AUTOMATIC_CHANGES_ALLOWED=false.**
`MONITOR_ONLY` remains the default operating mode.

## Runtime and dependencies

| Item | Contract | Verified |
|---|---|---|
| Python | 3.8+ (syntax/stdlib compatible with 3.8) | Python 3.8.13 on `MT-03122437AA` |
| Python 3.12 | Ubuntu 24.04 default runtime, expected only | 3.12.16 standalone + PyYAML 6.0.1 pure: 204/204 OK (local runtime) |
| Python 3.13 | Independent acceptance runtime | 3.13.18 standalone + PyYAML 6.0.1 pure: 204/204 OK; bounded 204/204 PASS (local runtime) |
| PyYAML | `PyYAML>=5.4`, `yaml.SafeLoader` only | 5.4.1 (host) and 6.0.1 pure-Python sources in lab; Python 3.8/3.12/3.13 204/204 OK |
| Ubuntu 24.04 package | `python3-yaml` 6.0.1-2build2 (packages.ubuntu.com/noble) | package version confirmed; no global pip and no `--break-system-packages` used |
| WEM package | stdlib only otherwise (`sqlite3`, `http.client`, `unittest`, AF_UNIX broker socket) | 204/204 regression tests |

Installation of the YAML dependency uses the distribution package manager only, for example
`sudo apt-get install python3-yaml` on Ubuntu 24.04 (package version 6.0.1-2build2) or the
distribution `python3-pyyaml` package on ROSA/RHEL-like hosts. WEM itself is not installed
with pip and does not use user/global site-packages. If PyYAML is missing, managed YAML
operations fail closed with `YAML_DEPENDENCY_MISSING` (passive monitoring without managed
YAML is unaffected).

## Layout, service and database

- `/opt/wem` read-only code; `/etc/wem` `0750 root:wem`; config/secret `0640 root:wem`;
  `/var/lib/wem` `0700 wem:wem`; SQLite/WAL/SHM and lock `0600`; backups `0600` in `0700`;
  systemd templates in `systemd/` (oneshot, hardening, loopback-only, `SuccessExitStatus=0 3`).
- M4-03/M4-04 privilege separation (preferred for production root `0600` Mihomo YAML):
  `/etc/wem/wem-broker.json` (`root:root 0600`), `/opt/wem/libexec/wem-config-broker.py`
  (`root:root 0755`), `wem-config-broker.service` (`Type=notify`, `User=root`,
  `Group=wem`, `SupplementaryGroups=root`, `ProtectSystem=strict`, `ProtectHome=true`,
  `PrivateDevices=true`, `RestrictAddressFamilies=AF_UNIX`, `MemoryDenyWriteExecute=true`,
  `CapabilityBoundingSet=`, `NoNewPrivileges=true`, `Restart=on-failure`, `RestartSec=2s`,
  `RestartPreventExitStatus=2`, `StartLimitIntervalSec=60`, `StartLimitBurst=5`,
  `TimeoutStartSec=15s`, `ReadWritePaths=/etc/mihomo /var/lib/wem-broker`), socket
  `/run/wem/config-broker.sock` (`0660 root:wem`, peer uid checked; bind verifies
  uid/gid/mode and removes failed socket; `sd_notify(READY=1)` after bind).
  `Group=wem` avoids CAP_CHOWN on socket gid; `SupplementaryGroups=root`
  lets root-owned temp/backup files be chgrp'd to `root:root` without CAP_CHOWN
  (kernel-verified; see `docs/qualification-pilot-m4-04.md`).
  The broker unit must **not** use `StateDirectory=` (WEM-M4-05 finding: systemd
  recursively resets ownership of `StateDirectory` contents to `User=/Group=` at each
  start, changing `root:root` backups to `root:wem`; the EE isolated Q1 reproduced
  `CONFIG_EXTERNAL_OWNER`). The installer pre-creates the broker state root:
  `sudo install -d -o root -g root -m 0700 /var/lib/wem-broker` (must already exist
  before broker start because `ReadWritePaths` refers to it).
  Broker backups live in `/var/lib/wem-broker/backups` (`root:root 0700`, files
  `root:root 0600`); the broker creates/chmods them itself and `load_backup` rejects
  wrong owner/group/mode (`ROLLBACK_BACKUP_METADATA`). Restart, reinstall and unit
  upgrades never call `chown` on this tree; OWNER repairs external ownership changes
  explicitly and restarts the broker.
- Atomic write contract (M4-04): full write with short-write/EINTR handling; fchmod/fchown
  fail closed before replace; fstat uid/gid/mode verification; temp size+SHA-256
  verification; fsync; final CAS immediately before `os.replace`; strict directory fsync;
  post-write metadata and readback verification; temp cleanup on any pre-replace error.
  Backups use the same fail-closed metadata/fsync/readback/cleanup path. Errors after
  replace are reported as errors (transaction rolls back or blocks; never false
  NO_CHANGE). Directories should have no external concurrent writers; CAS/replace race
  window is documented as a residual risk.
- `wem-maintenance.service` executes `maintenance run` with `WorkingDirectory=/opt/wem`
  and `PYTHONPATH=/opt/wem`; **no `MemoryDenyWriteExecute`** because official WARPScout
  v0.19.0 crashes with SIGSEGV under it (WEM-M4-03 qualification). `TimeoutStartSec=600s`,
  `TimeoutStopSec=15s`, `maintenance.cycle_time_budget_s` default 480 bounds Scout work.
- Transactional broker dependency (M4-06A-R1): when `transaction.broker_socket` is
  configured, install the separate drop-in `systemd/wem-maintenance-broker.conf` as
  `/etc/systemd/system/wem-maintenance.service.d/10-broker.conf` with
  `Requires=wem-config-broker.service` and `After=wem-config-broker.service`. This makes
  the static broker start before scheduled Maintenance after a VPS reboot and waits for
  its `Type=notify` `READY=1` readiness (bounded by broker `TimeoutStartSec=15s`). The
  base `wem-maintenance.service` intentionally has no global broker dependency, so
  direct-file configurations and Monitor remain broker-independent. Direct CLI
  `maintenance run` without a broker fails closed with structured
  `BROKER_UNAVAILABLE` (outcome `BLOCKED`, exit 3), and Monitor never requires the broker.
- SQLite schema `PRAGMA user_version=3`; transactional migration v1/v2→v3 preserves
  history; backup/rollback procedure is in `docs/mvp4-upgrade-guide.md`.
- `MONITOR_ONLY` default; `maintenance dry-run` is the MVP-3 active diagnostic/planning
  workflow (WARPScout checks/discovery allowed, no Mihomo mutation); `maintenance run` with
  `DRY_RUN` validates the transaction candidate/diff without config write, backup, Mihomo
  reload or functional API probe (active Scout diagnostics used by planning remain allowed).
  With `transaction.broker_socket` set, `maintenance run` DRY_RUN uses broker `preview`
  only and never reads/writes the root config file from WEM.
- `AUTO_MAINTENANCE` is prohibited on production without separate OWNER GO; `transaction`
  section is optional and explicit; production automatic changes remain disabled.
  Detailed OWNER commands: `docs/qualification-pilot-m4-03.md`.

## Reproducible verification

```bash
cd tools/wem
# Whole-suite bound (expected ~6–7 s on the lab host):
timeout 60s python3 -m unittest discover -s tests
# Per-test bounded runner (each test in its own process group, timeout kills group,
# verifies no process remains in the group):
python3 scripts/run_bounded_tests.py --timeout 20 --json-out /tmp/wem-bounded.json
```

Integration qualification evidence (`WEM-M4-02`): whole suite **177/177 OK**
(Python 3.8.13, `6.5s`), `timeout 30s` succeeded, per-test bounded runner **177/177 PASS**
(0 timeouts, 0 orphan process groups, slowest test ~1.2 s), PyYAML 6.0.1 pure-Python lab
run **177/177 OK**, no orphan processes after suite (`ps` scan). Real official Mihomo
v1.19.36 laboratory executed only on loopback without root/TUN/routing changes; system
route tables were fingerprinted unchanged.

Production qualification preparation evidence (`WEM-M4-03`): whole suite **189/189 OK**
(177 preserved + 12 M4-03 tests; Python 3.8.13), bounded runner and PyYAML 6.0.1
pure-Python run **189/189 OK**, real Mihomo v1.19.36 loopback lab **7/7 scenarios PASS**
(4 prior scenarios + full chain commit, full chain rollback, broker full chain commit;
routes unchanged), WARPScout v0.19.0 sandbox qualification PASS (official binary SHA-256
`43bcae80…2cebc80`; bwrap + no capabilities + no TUN + AF_UNIX/AF_INET/AF_INET6 seccomp
+ NoNewPrivileges + read-only system; `MemoryDenyWriteExecute=yes` SIGSEGV reproduced).
Python 3.12 runtime remains **NOT_TESTED** (interpreter absent on host).

Final qualification (`WEM-M4-05`): whole suite **204/204 OK** on Python 3.8.13 (host PyYAML), Python 3.8.13 with PyYAML 6.0.1 pure (`ResourceWarning` as error also 204/204), Python 3.12.16 and Python 3.13.18 with PyYAML 6.0.1 pure; bounded runner 204/204 PASS on all three (0 timeouts, 0 orphans; Python 3.13 total 28.886 s, slowest 1.197 s). Python 3.13.5 timeout of the independent environment was not reproduced; the runner now fails on any per-test timeout/orphan. Real Mihomo v1.19.36 loopback lab **7/7 scenarios PASS** (commit, rollback after reload, interrupted recovery, external edit blocked, full chain commit/rollback, broker full chain commit; routes unchanged). UDP handshake is verified, **not** full WARP traffic. StateDirectory probe PASS (unit has no `StateDirectory=`; first backup `0700`/`0600`; restart/reinstall preserve; ownership drift rejected and directory repaired).

Production findings and atomic write hardening evidence (`WEM-M4-04`): whole suite
**199/199 OK** (189 preserved + 10 M4-04 tests; Python 3.8.13; PyYAML 6.0.1 also
199/199), bounded runner 199/199 PASS (0 timeouts, 0 orphans), real Mihomo v1.19.36
loopback lab 7/7 scenarios PASS, isolated broker qualification under real systemd
user-manager sandbox (`NoNewPrivileges`, `MemoryDenyWriteExecute`,
`RestrictAddressFamilies=...,AF_UNIX`, `ProtectSystem=strict`, `ProtectHome`,
`PrivateTmp`, `ReadWritePaths`) and capability-free user namespace (`CapEff=CapBnd=0`,
`NoNewPrivs=1`, synthetic root:root 0600 YAML; backup/apply/restore, CAS, short write,
fchmod/fchown/fsync failures, cleanup, restart/recovery) all checks PASS; real-kernel
supplementary-group rights test PASS. Production EE VPS evidence remains
OWNER-PROVIDED; `PRODUCTION_QUALIFIED=false`.

### Timeout investigation and hardening

The independent acceptance regression was reported as TIMEOUT outside the original
environment while the same 177 tests complete in ~6.5 s here. Investigated contributing
risks and hardened them:
1. Generated synthetic test scripts used `#!/usr/bin/env python3`, depending on PATH
   interpreter selection; they now use the running interpreter (`sys.executable`).
2. Test HTTP server teardown could join handler threads that sleep during timeout tests on
   some Python versions; test servers now set `daemon_threads=True` and
   `block_on_close=False`.
3. Timeout/orphan test intentionally spawns a 30 s sleeping child; `bounded_run` kills the
   process group, and the new bounded runner additionally enforces per-test timeout and
   verifies the process group is gone (kill group and check `killpg(pgid, 0)`).
4. A single global external timeout can be shorter than a shared/emulated environment's
   startup overhead (~177 subprocess/CLI/loopback cases). Use `timeout 60s` (whole suite)
   or the bounded per-test runner above; results are deterministic in the lab.
5. Python 3.12 runtime remains **NOT_TESTED** (no interpreter on host); PyYAML 6.0.1 API
   compatibility was tested using extracted pure-Python sources without global pip.

## Network and authority boundaries

- Mihomo API is loopback-only (`127.0.0.1`/`::1`/`localhost`): `PassiveClient` GET-only;
  `ActiveMaintenanceClient` strictly `PUT /configs` and `GET /proxies/{name}/delay` plus
  version/proxies reads, bounded timeouts/sizes, Bearer secret from file or `none`.
- WARPScout execution is bounded subprocess without shell, process-group cleanup; real
  external scans require separate OWNER GO and were not performed.
- No production VPS access, no production Mihomo reload/config change, no push/PR/merge,
  no Core/CI changes in this qualification.
