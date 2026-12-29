# WEM 0.3.0-mvp3 — DRY_RUN pilot operator guide

**NOT PRODUCTION QUALIFIED.** `MONITOR_ONLY` remains the code default and the default of the
synthetic example configuration. Every maintenance run is a diagnostic `DRY_RUN`: WEM never
changes Mihomo, never runs reload/restart or `PUT /configs`, never selects a proxy and never
applies a plan. Real WARP scans and a production WARPScout account require a separate
`OWNER GO`; production use is not qualified by this package.

## 1. Layout and resource budget

| Path | Contents | Permissions |
|---|---|---|
| `/opt/wem/` | Release application (`wem/`, `bin/warpscout` installed separately, docs, systemd templates, synthetic examples) | `root:root 0755` |
| `/etc/wem/wem.json` | Schema v2 operator config (start from `examples/wem_config_v3_synthetic_dry_run.json`) | `root:wem 0640` |
| `/etc/wem/mihomo.secret` | Loopback Mihomo API secret (read-only file reference) | `root:wem 0640` |
| `/etc/wem/warpscout-account.json` | WARPScout account file provisioned by OWNER (never in archives/repo) | `root:wem 0640` |
| `/var/lib/wem/wem.sqlite3` | SQLite history, WAL/SHM; schema version 2 after upgrade | `wem:wem 0600` (dir `0700`) |
| `/var/lib/wem/monitor.lock` | Monitor/maintenance single-writer coordination lock | `wem:wem` |

Resource budget (laboratory defaults, not production-qualified): monitor cycle every 30 s,
short-lived process, no bulk history in memory; maintenance runs daily and is idle when no
proxy qualifies, otherwise at most 20 candidates by default and one bounded WARPScout
`scan` invocation per discovery/verification with 120 s hard timeout, 4 MiB stdout / 64 KiB
stderr caps, no shell, process-group cleanup. SQLite rows are pruned under the configured
retention (default 30 days); maintenance state/candidates retention is bounded by
`active_retention_days`, `candidate_retention_days`, `generation_history_retention_days`
(defaults 30 days). Expect low single-digit CPU% during a scan and tens of MiB RSS at most;
size the host for Python 3.8+ stdlib only, with no external Python packages.

## 2. Upgrade from MVP-2 (`0.2.0-mvp2`) preserving SQLite history

1. Stop WEM timers/services only (never Mihomo):
   `sudo systemctl stop wem-maintenance.timer wem-maintenance.service wem-monitor.timer wem-monitor.service`.
2. Take a consistent pre-upgrade backup (service stopped):
   `sudo sqlite3 /var/lib/wem/wem.sqlite3 ".backup '/root/wem-mvp2-preupgrade.sqlite3'"` and keep permissions `0600`.
3. Keep `/var/lib/wem/` and `/etc/wem/` in place. Replace only `/opt/wem/` with the new
   release extracted from `wem-0.3.0-mvp3.tar.gz` (verify its SHA-256 and manifest first).
4. Review the existing `/etc/wem/wem.json` against
   `examples/wem_config_v3_synthetic_dry_run.json`. Add the optional `maintenance` block
   explicitly (omitted means disabled / `MONITOR_ONLY`) and add `active_endpoint` only to
   allowlisted proxies that OWNER authorizes for active checks; use canonical `ip:port`.
   Keep real values out of repositories and support chats.
5. Validate without network or secret reads:
   `sudo -u wem env PYTHONPATH=/opt/wem PYTHONDONTWRITEBYTECODE=1 /usr/bin/python3 -m wem config validate --config /etc/wem/wem.json --json`.
6. Run one manual monitor cycle and then one manual maintenance dry-run (sections 4–5).
   Opening SQLite performs transactional schema v1→v2 migration in place; existing monitor
   history is preserved and never transferred to a different generation. Confirm
   `PRAGMA user_version` is 2 and MVP-2 history remains visible in `wem status --live` / reports.
7. Install updated systemd templates if changed, run `systemctl daemon-reload`, and re-enable
   only the timers OWNER approved.

## 3. Install WARPScout v0.19.0 (official binary only)

1. Obtain only the official WARPScout `v0.19.0` release for Linux amd64 from
   `https://github.com/vernette/warpscout/releases/tag/v0.19.0`; expect archive
   `warpscout_0.19.0_linux_amd64.tar.gz` with SHA-256
   `7cc3793a613c2e34bf63341c85dbe07660d07178a7abcb15b65022c400c21f37` and extracted
   `warpscout` SHA-256 `43bcae80394625ac015a202065c72083600c9686196d3955aa317d7922cebc80`.
   Verify both hashes before installation; do not substitute an unofficial build.
2. Install to `/opt/wem/bin/warpscout` (`root:root 0755`) and verify permissions:
   `sudo install -d -o root -g root -m 0755 /opt/wem/bin` then
   `sudo install -o root -g root -m 0755 warpscout /opt/wem/bin/warpscout`.
3. Smoke-test locally without external scanning:
   `/opt/wem/bin/warpscout version` must print `0.19.0`.
4. Provision the WARPScout account file at the configured
   `maintenance.scout_account_file` (for example `/etc/wem/warpscout-account.json`) using the
   official WARPScout registration procedure and an OWNER-approved account; this step is
   outside WEM and may contact WARP infrastructure, so it needs separate `OWNER GO`. WEM only
   passes the file path to WARPScout; it never reads or logs account contents. Set
   `root:wem 0640` (or tighter) and never store it in the release archive, repository, or chat.
5. Local laboratory checks of version/help/bounded execution are already recorded in the
   acceptance evidence (`WARPSCOUT-LAB.log`). Real discovery/verification scans require the
   same separate `OWNER GO`.

## 4. Manual maintenance DRY_RUN

Use the operator config with `maintenance.enabled=true`, `maintenance.mode="DRY_RUN"`,
`active_checks_enabled=true`, and explicitly authorized allowlist entries/account path.
Start with `enabled=false` / `MONITOR_ONLY` until these manual checks pass:

```bash
sudo -u wem env PYTHONPATH=/opt/wem PYTHONDONTWRITEBYTECODE=1 \
  /usr/bin/python3 -m wem maintenance dry-run --config /etc/wem/wem.json --json
```

Review the JSON output: state (`HEALTHY` no action; `FAILURE_CONFIRMED` active confirmation
then discovery; `RECOVERING` after spontaneous recovery; `COOLDOWN` suppresses repeated
plans; `UNKNOWN` produces no action). A plan, if any, is a proposal only and is never
applied. Exit code 0 is normal diagnostic completion; 3 indicates a diagnostic finding
(including non-ready/unknown state), not an automatic change. Repeat a second run within
cooldown to confirm no repeated plan is proposed.

## 5. Enable the daily timer

After manual smoke and OWNER approval:

```bash
sudo install -o root -g root -m 0644 /opt/wem/systemd/wem-maintenance.service /etc/systemd/system/
sudo install -o root -g root -m 0644 /opt/wem/systemd/wem-maintenance.timer   /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemd-analyze verify /etc/systemd/system/wem-maintenance.service /etc/systemd/system/wem-maintenance.timer
sudo systemctl enable --now wem-maintenance.timer
systemctl list-timers wem-maintenance.timer --no-pager
```

The template timer runs daily at 04:00 local time with `RandomizedDelaySec=5m`; the service
is `Type=oneshot` with `SuccessExitStatus=0 3`, no restart, hardened systemd settings and
`TimeoutStartSec=600s`. It has no write access outside `/var/lib/wem` and reads
`/etc/wem` and `/opt/wem` read-only. It does not touch Mihomo or network firewalls.

## 6. Rollback to MVP-2 (`0.2.0-mvp2`)

WEM does not implement a v2→v1 database downgrade. Rollback restores the pre-upgrade
application and the pre-upgrade history snapshot:

1. Stop and disable WEM timers/services:
   `sudo systemctl stop wem-maintenance.timer wem-maintenance.service wem-monitor.timer wem-monitor.service`;
   `sudo systemctl disable wem-maintenance.timer wem-monitor.timer`.
2. Preserve the current v2 environment for analysis (copy `/var/lib/wem/wem.sqlite3` and its
   WAL/SHM, if present, to a safe location with restrictive permissions).
3. Remove the maintenance unit files from `/etc/systemd/system/` and run
   `sudo systemctl daemon-reload`; do not touch Mihomo, routing, firewall or DNS.
4. Replace `/opt/wem/` with the saved `wem-0.2.0-mvp2` release. Restore the pre-upgrade
   SQLite backup from section 2 (`/root/wem-mvp2-preupgrade.sqlite3`) to
   `/var/lib/wem/wem.sqlite3` (remove stale `-wal`/`-shm` first, preserve `0600`), so MVP-2
   history from that snapshot is intact. Remove or set aside
   `/etc/wem/warpscout-account.json` only if OWNER decides it is no longer needed.
5. Validate config and run `wem version` / one manual `monitor once --live` smoke check before
   re-enabling the MVP-2 monitor timer. Post-upgrade observations not present in the pre-upgrade
   snapshot remain only in the preserved v2 copy; they are not automatically merged back.

## 7. Boundaries

No production credentials, IPs, configs, databases or raw operational logs are included in
this package. `AUTOMATIC_CHANGES_ALLOWED=false`, `PLAN_APPLY_ALLOWED=false`,
`PRODUCTION_QUALIFIED=false`, `MONITOR_ONLY` default. Never perform reload, restart,
`PUT /configs`, proxy selection, Mihomo YAML changes or production VPS access as part of
this pilot without a separate `OWNER GO`.
