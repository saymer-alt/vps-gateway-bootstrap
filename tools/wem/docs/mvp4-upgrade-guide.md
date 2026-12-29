# WEM 0.4.0-mvp4 Upgrade Guide (from 0.3.0-mvp3)

**NOT PRODUCTION QUALIFIED.** `MONITOR_ONLY` is the default; `AUTO_MAINTENANCE` is not
authorized for production in this package. `PRODUCTION_AUTOMATIC_CHANGES_ALLOWED=false`.
No production VPS/Mihomo changes or production configs are included.

## 1. Dependency installation (distribution packages only)

WEM has one external dependency: `PyYAML>=5.4` for managed YAML (`yaml.SafeLoader`).
Install it with the OS package manager; **do not** use global `pip` or
`--break-system-packages`:

```bash
# Ubuntu 24.04: package python3-yaml 6.0.1-2build2 (Python 3.12)
sudo apt-get update
sudo apt-get install -y python3-yaml

# ROSA/RHEL-like hosts (package name varies by distribution):
sudo dnf install -y python3-pyyaml
```

Verify without touching WEM: `python3 -c "import yaml; print(yaml.__version__)"` (must be
>=5.4; host-lab verified 5.4.1 and 6.0.1). If PyYAML is missing, managed YAML operations
fail closed with `YAML_DEPENDENCY_MISSING`. Passive monitoring and `maintenance dry-run`
without managed YAML still work. Python 3.8.13 is lab-verified; Ubuntu 24.04 Python 3.12
was not available on the lab host (`NOT_TESTED`), use the distribution package.

## 2. Pre-upgrade backup (OWNER, controlled stage)

1. Stop only WEM timers/services, never Mihomo:
   ```bash
   sudo systemctl stop wem-maintenance.timer wem-maintenance.service \
        wem-monitor.timer wem-monitor.service
   ```
2. Take a consistent SQLite backup and config backup, keep restrictive permissions:
   ```bash
   sudo sqlite3 /var/lib/wem/wem.sqlite3 ".backup '/root/wem-mvp3-preupgrade.sqlite3'"
   sudo chmod 0600 /root/wem-mvp3-preupgrade.sqlite3
   sudo cp -p /etc/wem/wem.json /root/wem-mvp3-preupgrade-wem.json
   sudo chmod 0600 /root/wem-mvp3-preupgrade-wem.json
   sudo sqlite3 /var/lib/wem/wem.sqlite3 "PRAGMA quick_check;"   # expect ok
   ```
3. Keep `/etc/wem/` and `/var/lib/wem/` in place; replace only `/opt/wem/` with the new
   release after verifying its SHA-256 and manifest:
   ```bash
   sha256sum -c wem-0.4.0-mvp4.tar.gz.sha256   # or compare published SHA-256
   tar -xzf wem-0.4.0-mvp4.tar.gz
   sudo rm -rf /opt/wem.wem-prev && sudo mv /opt/wem /opt/wem.wem-prev
   sudo install -d -o root -g root -m 0755 /opt/wem
   sudo cp -a wem-0.4.0-mvp4/. /opt/wem/
   ```

## 3. Configuration validation and migration

Existing schema v2 JSON configs remain valid; no mandatory config rewrite is required.
- Keep `maintenance` absent or `enabled=false` / `mode="MONITOR_ONLY"` for default mode.
- For dry-run planning use `enabled=true`, `mode="DRY_RUN"`, `active_checks_enabled=true`
  (WARPScout active diagnostics/discovery remain permitted; Mihomo is not changed).
- `transaction` section is optional and required only for transactional validation/apply.
  Do not set `mode="AUTO_MAINTENANCE"` or `auto_maintenance_enabled=true` on production
  without a separate OWNER GO and qualified pilot.
- Run validation without network/secret reads:
  ```bash
  sudo -u wem env PYTHONPATH=/opt/wem PYTHONDONTWRITEBYTECODE=1 \
    /usr/bin/python3 -m wem config validate --config /etc/wem/wem.json --json
  ```
- Opening the DB through the first writable WEM command performs transactional migration
  schema 2 → 3 (new transaction journal/events/blocks tables plus `candidates.endpoint`;
  all accumulated monitor history, generations, observations, candidates and maintenance
  state are preserved). Schema 1 → 3 is also supported. A synthetic schema-2 upgrade copy
  was verified in the WEM-M4-02 lab (user_version 3, quick_check ok, row counts preserved).
  Verify after migration:
  ```bash
  sudo -u wem env PYTHONPATH=/opt/wem PYTHONDONTWRITEBYTECODE=1 \
    /usr/bin/python3 -m wem monitor once --config /etc/wem/wem.json --live --json
  sudo -u wem sqlite3 /var/lib/wem/wem.sqlite3 "PRAGMA user_version; PRAGMA quick_check;"
  sudo -u wem env PYTHONPATH=/opt/wem PYTHONDONTWRITEBYTECODE=1 \
    /usr/bin/python3 -m wem status --config /etc/wem/wem.json --live
  ```
  WEM does not implement in-place schema downgrade.

## 4. Manual smoke checks and systemd templates

```bash
sudo -u wem env PYTHONPATH=/opt/wem PYTHONDONTWRITEBYTECODE=1 /usr/bin/python3 -m wem version
sudo -u wem env PYTHONPATH=/opt/wem PYTHONDONTWRITEBYTECODE=1 \
  /usr/bin/python3 -m wem maintenance dry-run --config /etc/wem/wem.json --json
sudo -u wem env PYTHONPATH=/opt/wem PYTHONDONTWRITEBYTECODE=1 \
  /usr/bin/python3 -m wem history --config /etc/wem/wem.json --live --window 24h
```

Review state/plan output only; `plan_apply_allowed=false` and
`automatic_changes_allowed=false` in MONITOR_ONLY/DRY_RUN. Systemd templates are in
`/opt/wem/systemd/` (`wem-monitor.service/.timer`, `wem-maintenance.service/.timer`);
install/enable only after manual smoke and OWNER GO. Do not enable automatic apply.

## 5. Rollback to 0.3.0-mvp3

WEM 0.3.0-mvp3 does not understand schema 3. Rollback restores the application and the
pre-upgrade schema-2 database snapshot; it does not downgrade schema in place:

1. Stop and disable WEM timers/services (never stop Mihomo).
2. Preserve the current schema-3 environment for analysis with restrictive permissions
   (`0600` database/WAL/SHM copy).
3. Replace `/opt/wem/` with the saved `wem-0.3.0-mvp3` release; restore the pre-upgrade
   backup `/root/wem-mvp3-preupgrade.sqlite3` to `/var/lib/wem/wem.sqlite3` (remove stale
   `-wal`/`-shm`, preserve `wem:wem 0600`).
4. Restore the pre-upgrade `/etc/wem/wem.json` backup, or remove MVP-4-only config fields
   before validation (`maintenance.auto_maintenance_enabled`, optional `transaction`
   block): MVP-3 strict config validation rejects unknown fields. Then validate config
   (`wem config validate`) and run one manual `monitor once --live` smoke check with
   MVP-3, then re-enable only operator-approved timers. Post-upgrade history created after
   the backup stays in the preserved schema-3 copy and is not merged back. Mihomo is
   untouched by WEM rollback.

## 5a. M4-03 qualification update (same version `0.4.0-mvp4`)

The M4-03 package keeps database schema 3 and config schema 2; it adds optional fields
(`transaction.broker_socket`, `maintenance.cycle_time_budget_s`) and the root config
broker. To adopt it on an existing MVP-4 host:

1. Replace `/opt/wem/` with the M4-03 release after SHA-256 verification (keep
   `/opt/wem.wem-prev`, `/etc/wem/`, `/var/lib/wem/`).
2. For a root-owned `0600` Mihomo config, install `wem-config-broker.service`,
   `/etc/wem/wem-broker.json` (`root:root 0600`, real `allowed_uid`, `config_path`,
   `proxy_name`, `/var/lib/wem-broker/backups`) and set `transaction.broker_socket` in
   `wem-pilot.json`. Verify with the broker `status` request (hashes only).
3. Replace the maintenance unit/override with the updated `wem-maintenance.service`
   (ExecStart `maintenance run --config /etc/wem/wem-pilot.json --json`,
   `WorkingDirectory=/opt/wem`, `PYTHONPATH=/opt/wem`) and remove
   `MemoryDenyWriteExecute=yes` from any override — official WARPScout v0.19.0 crashes
   with SIGSEGV under it.
4. Keep `maintenance.mode="DRY_RUN"` and run one manual `maintenance run --json`:
   expect no config write, no backup, no Mihomo reload. `AUTO_MAINTENANCE` only after
   separate OWNER GO; full commands are in `docs/qualification-pilot-m4-03.md`.
5. Rollback of this update: stop/disable `wem-config-broker.service` and WEM timers,
   restore `/opt/wem.wem-prev`, remove `broker_socket`/`cycle_time_budget_s` from
   `wem-pilot.json` (older M4-02 strict validation rejects unknown fields), restore the
   previous unit files, `systemctl daemon-reload`. Mihomo is untouched; preserve
   `/var/lib/wem-broker/` for analysis.

## 5b. M4-04 production findings and atomic write hardening (same version `0.4.0-mvp4`)

The M4-04 package keeps database schema 3 and config schema 2 (no new config fields; no
data migration needed). Apply on a host that already runs the M4-03 broker/MVP-4:

1. Replace `/opt/wem/` with the M4-04 release after SHA-256 verification (keep
   `/opt/wem.wem-prev` and `/etc/wem/`, `/var/lib/wem/`).
2. Replace the broker unit with the canonical `systemd/wem-config-broker.service`:
   `Type=notify`, `Group=wem`, `SupplementaryGroups=root`, empty
   `CapabilityBoundingSet`, bounded `Restart=on-failure` (`RestartSec=2s`,
   `RestartPreventExitStatus=2`, `StartLimitIntervalSec=60`, `StartLimitBurst=5`),
   `TimeoutStartSec=15s`. Remove the temporary OWNER workaround (`Group=root`,
   `Restart=no`) from any drop-in/override, `systemctl daemon-reload`, verify
   `systemctl cat`/`systemctl show` and restart the broker. Expected: socket
   `/run/wem/config-broker.sock` is `root:wem 0660`, `NRestarts=0`, broker is
   `active (running)`, and a `status` request works as `wem`.
3. Do not re-enable `MemoryDenyWriteExecute` in `wem-maintenance.service` (WARPScout
   v0.19.0 SIGSEGV finding from M4-03); the broker service keeps the flag.
4. Run the regression suite (`199/199`) and a synthetic transactional DRY_RUN; then
   proceed with the M4-04 runbook (`docs/qualification-pilot-m4-04.md`) before any
   `AUTO_MAINTENANCE` OWNER GO.
5. Rollback: stop/disable `wem-config-broker.service` and WEM timers; restore
   `/opt/wem.wem-prev` and the previous unit files; `systemctl daemon-reload`. Config
   schema and SQLite schema are unchanged; preserve broker backups for analysis. Mihomo
   itself is untouched.

## 5c. M4-05 StateDirectory finding fix (same version `0.4.0-mvp4`)

The M4-05 package keeps database schema 3 and config schema 2 (no new config fields; no
data migration needed). It changes the broker unit and backup metadata contract:

1. Stop the broker and WEM timers (never stop Mihomo): `sudo systemctl stop
   wem-config-broker.service wem-maintenance.timer`.
2. Pre-create the broker state root as `root:root 0700` and repair the previous
   `StateDirectory=wem-broker` directory (`root:wem`) without deleting backups:
   `sudo install -d -o root -g root -m 0700 /var/lib/wem-broker` and, if it exists,
   `sudo chown -R root:root /var/lib/wem-broker`. Verify backup files are `root:root
   0600` and `/var/lib/wem-broker/backups` is `root:root 0700` when present.
3. Replace `/opt/wem/` with the M4-05 release after SHA-256 verification, and replace
   `systemd/wem-config-broker.service` with the canonical unit. The canonical unit has
   **no `StateDirectory=`** and uses `ReadWritePaths=/etc/mihomo /var/lib/wem-broker`;
   `Group=wem`, `SupplementaryGroups=root`, `CapabilityBoundingSet=`, `Type=notify`,
   and the bounded `Restart=on-failure` settings are unchanged. Remove any local
   `StateDirectory=` line or drop-in from the broker unit.
4. `sudo systemctl daemon-reload && sudo systemctl start wem-config-broker.service`;
   then verify socket `root:wem 0660`, `NRestarts=0`, state root `root:root 0700`, and
   a broker `status` request (hash only).
5. Run the bounded regression suite (now >199 tests) and a synthetic transactional
   DRY_RUN; verify a first isolated backup creates `/var/lib/wem-broker/backups`
   `root:root 0700` and its file `root:root 0600`, and that a broker restart preserves
   both. Production qualification and `AUTO_MAINTENANCE` remain disabled.
6. Rollback: stop/disable the broker and WEM timers, restore `/opt/wem.wem-prev` and the
   previous unit files, `sudo systemctl daemon-reload`. Config and SQLite schemas are
   unchanged; preserve `/var/lib/wem-broker/` backups for analysis. Mihomo is untouched.

## 5d. M4-06A-R1 cold-boot transactional broker dependency (same version `0.4.0-mvp4`)

This release fixes the EE incident where the first Maintenance after a VPS reboot ran
with the static broker inactive and no Unix socket. Keep `DRY_RUN` as the default and do
not enable `AUTO_MAINTENANCE` without separate OWNER GO.

1. Stop WEM Maintenance timer and broker (never stop Mihomo):
   `sudo systemctl stop wem-maintenance.timer wem-maintenance.service wem-config-broker.service`.
2. Migrate from M4-04 and include the M4-05 StateDirectory repair: replace `/opt/wem`
   with this release after SHA-256 verification; pre-create `/var/lib/wem-broker` as
   `root:root 0700` (`sudo install -d -o root -g root -m 0700 /var/lib/wem-broker`) and,
   if upgrading from the M4-04 `StateDirectory` layout, repair ownership without deleting
   backups (`sudo chown -R root:root /var/lib/wem-broker`). Confirm
   `/var/lib/wem-broker/backups` is `root:root 0700` and every backup file is `root:root
   0600`; preserve them for rollback/analysis.
3. Install the canonical broker unit `systemd/wem-config-broker.service` (no
   `StateDirectory=`; `Type=notify`; bounded restart) and verify:
   `sudo systemctl daemon-reload`; `sudo systemctl start wem-config-broker.service`;
   `systemctl show wem-config-broker.service -p ActiveState -p SubState -p NRestarts -p Type`
   and `sudo stat -c '%U:%G %a %n' /run/wem/config-broker.sock` (expect `root:wem 660`).
4. For deployments with `transaction.broker_socket` configured, install the separate
   transactional drop-in (do NOT add a global dependency to the base unit):
   `sudo install -D -m 0644 /opt/wem/systemd/wem-maintenance-broker.conf /etc/systemd/system/wem-maintenance.service.d/10-broker.conf`.
   It must contain `[Unit]`, `Requires=wem-config-broker.service`, and
   `After=wem-config-broker.service`. Keep the base `wem-maintenance.service` without
   `Requires=`/`After=wem-config-broker.service`; configurations without a broker must
   continue using the direct-file path. Run `sudo systemd-analyze verify
   /etc/systemd/system/wem-maintenance.service /etc/systemd/system/wem-maintenance.service.d/10-broker.conf`
   and check `systemctl list-dependencies wem-maintenance.service` includes the broker.
5. Verify **automatic** start at next boot without touching Mihomo: after an OWNER
   reboot window, check `systemctl is-active wem-config-broker.service`,
   `systemctl is-active wem-maintenance.timer`, socket `root:wem 660`, broker
   `NRestarts=0`, and that the scheduled Maintenance journal shows exit 0/3 (no
   `INTERNAL_ERROR`). A direct `maintenance run --json` with the broker stopped must
   show structured `BROKER_UNAVAILABLE` (outcome `BLOCKED`, exit 3) and leave Mihomo YAML
   unchanged; Monitor must continue without broker. Do not claim full reboot lab PASS
   from static verification alone — record the actual reboot/service journal evidence.
6. Rollback: stop `wem-maintenance.timer` and `wem-config-broker.service`; restore
   `/opt/wem.wem-prev` and the previous unit/drop-in files (remove
   `wem-maintenance.service.d/10-broker.conf` if rolling back past this release);
   `sudo systemctl daemon-reload`. Config/SQLite schemas are unchanged; keep
   `/var/lib/wem-broker/backups` intact and verify ownership after rollback. Mihomo is
   untouched. Re-enable only operator-approved timers.

## 6. Package checksum

Verify `wem-0.4.0-mvp4.tar.gz` against its published SHA-256 before extraction. The
standalone archive contains `wem/` package, README, RELEASE-NOTES, LICENSE, docs
(including this guide, deployment contract, MVP-4 transaction contract/test matrix),
synthetic examples, and systemd templates; it excludes tests and Git metadata and contains
no production credentials/IPs/configs/logs.
