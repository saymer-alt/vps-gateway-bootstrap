# EE VPS Pilot Guide — WEM 0.2.0-mvp2 (`MONITOR_ONLY`)

**NOT PRODUCTION QUALIFIED.** This is a future operator guide for the first EE VPS pilot.
MultiTool does not perform installation, deployment, systemd enable/start, production access
or Mihomo changes. OWNER executes only after independent acceptance and explicit OWNER GO.

## 1. Scope and OWNER inputs

- Mode: `MONITOR_ONLY`; passive Mihomo API on loopback; history accumulation, metrics,
  degradation detection, selected exit/reserve observation; no endpoint replacement, reload,
  config write, Scout, WARP registration or maintenance.
- Example configuration: `examples/wem_config_v2_ee_3proxies.json` (synthetic names for three
  `DIRECT-WG` proxies). OWNER supplies actual values locally; never commit real production
  names/IPs/endpoints/accounts/secrets to repository or acceptance artifacts:
  - actual managed proxy names (three example entries);
  - loopback Mihomo API port (`external-controller` on `127.0.0.1`);
  - secret reference file path (or explicit `{"type":"none"}` only if API has no secret);
  - initial operator generation tokens (explicit assertion, not API fingerprint);
  - exit group name (`monitor.exit_group`);
  - DB path `/var/lib/wem/wem.sqlite3` and lock `/var/lib/wem/monitor.lock`.
- No Python source editing is required; only `/etc/wem/wem.json` and secret file handling.

## 2. Install and manual smoke (before timer)

Follow `docs/linux-install.md` §§1–3. Then run as service user:

```bash
sudo -u wem env PYTHONPATH=/opt/wem PYTHONDONTWRITEBYTECODE=1 \
  /usr/bin/python3 -m wem version
sudo -u wem env PYTHONPATH=/opt/wem PYTHONDONTWRITEBYTECODE=1 \
  /usr/bin/python3 -m wem config validate --config /etc/wem/wem.json --json
sudo -u wem env PYTHONPATH=/opt/wem PYTHONDONTWRITEBYTECODE=1 \
  /usr/bin/python3 -m wem monitor once --config /etc/wem/wem.json --live --json
sudo -u wem env PYTHONPATH=/opt/wem PYTHONDONTWRITEBYTECODE=1 \
  /usr/bin/python3 -m wem status --config /etc/wem/wem.json --live
sudo -u wem env PYTHONPATH=/opt/wem PYTHONDONTWRITEBYTECODE=1 \
  /usr/bin/python3 -m wem status --config /etc/wem/wem.json --live --json
sudo -u wem env PYTHONPATH=/opt/wem PYTHONDONTWRITEBYTECODE=1 \
  /usr/bin/python3 -m wem history --config /etc/wem/wem.json --live --window 1h
sudo -u wem env PYTHONPATH=/opt/wem PYTHONDONTWRITEBYTECODE=1 \
  /usr/bin/python3 -m wem history --config /etc/wem/wem.json --live --window 1h --json
```

Pre-timer checklist (all must hold before installing/enabling timer):

- API reachable on configured loopback destination and compatible version (`v1.19.36` or
  configured expected version);
- all configured managed proxies present in report/inventory (missing proxy is `UNKNOWN`,
  not omitted silently);
- storage writable at `/var/lib/wem` by `wem`; state dir 0700; DB/WAL 0600; no storage error;
- secret reference readable by `wem` when used (no symlink/world bits/empty); no secret in
  command lines/journal/report;
- no unexpected network destinations: only configured loopback Mihomo API (no external
  calls; no Scout; no active delay endpoints);
- `automatic_changes_allowed=false` in human/JSON reports;
- manual smoke exit code 0 or 3 (3 is diagnostic attention, not Monitor failure); exit 4/5/2
  must be diagnosed before enabling timer;
- Mihomo configuration file/selected exit unchanged after manual WEM run.

## 3. Enable periodic collection (OWNER, after smoke passes)

```bash
sudo install -o root -g root -m 0644 /opt/wem/systemd/wem-monitor.service /etc/systemd/system/
sudo install -o root -g root -m 0644 /opt/wem/systemd/wem-monitor.timer   /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemd-analyze verify /etc/systemd/system/wem-monitor.service /etc/systemd/system/wem-monitor.timer
sudo systemctl enable --now wem-monitor.timer
sudo systemctl status wem-monitor.timer --no-pager
sudo systemctl status wem-monitor.service --no-pager
journalctl -u wem-monitor.service -n 50 --no-pager
```

Timer starts 45 seconds after boot and then every 30 seconds. WEM does not start a daemon;
each cycle is a bounded oneshot. Diagnostic exit 3 is normal completion
(`SuccessExitStatus=0 3`); API failure exit 4 and storage exit 5 remain visible in systemd
status/journal; `Restart=no` prevents infinite loops. `Persistent=false` means missed
activations are not replayed in a burst; gaps are recorded honestly.

## 4. Observation checkpoints and data to collect

Run/judge at: immediately after first run; 15 minutes; 1 hour; 12–24 hours (OWNER may begin
the pilot before 24 hours of history exists; initial insufficient history is not a defect).

At each checkpoint record from status/history/systemd:

- observation count per proxy/series;
- success rate, trailing success/failure streaks;
- selected exit changes (`selected_exit_changes` / report) and reserve state;
- freshness and gaps (`observation_gaps` / report);
- API failures and error codes;
- generation state (`KNOWN_OPERATOR_ASSERTED` / `GENERATION_UNKNOWN` / `AMBIGUOUS_HISTORY`);
- DB size and WAL size (bounded retention 30 days; no VACUUM per run; high-water/WAL checked);
- monitor cycle duration and CPU/RAM overhead (journal/systemd/process inspection);
- confirm `automatic_changes_allowed=false` and no Mihomo changes.

## 5. Stop criteria and rollback

Stop the pilot if any of: unexpected load; DB/WAL growth beyond approved bounds; unexpected
HTTP requests or destinations; secret leakage; SQLite errors; repeated technical failures
(exit 4/5/2); any Mihomo change associated with WEM; repeated crash loops.

Rollback:

```bash
sudo systemctl stop wem-monitor.timer
sudo systemctl disable wem-monitor.timer
sudo systemctl stop wem-monitor.service   # if still active/queued
sudo systemctl daemon-reload              # after optional unit removal
```

- **Do not restart or modify Mihomo** to roll back WEM.
- Preserve `/var/lib/wem/` history/SQLite for analysis (do not delete by default).
- Remove/disable WEM units first; further cleanup per `docs/uninstall-rollback.md`.
- Escalate with evidence to coordinator/OWNER.

## 7. M4-03 transactional pilot addendum

For the controlled transition to transactional maintenance / `AUTO_MAINTENANCE`, use
`docs/qualification-pilot-m4-03.md`: updated maintenance unit (`maintenance run`,
`PYTHONPATH=/opt/wem`, no `MemoryDenyWriteExecute`), root `wem-config-broker.service`
for root-owned `0600` Mihomo YAML (`transaction.broker_socket`), DRY_RUN transaction
qualification, OWNER GO gate, emergency disable and full recovery commands. Everything
in this document remains valid for passive `MONITOR_ONLY` operation.
For the M4-04 production findings and atomic write hardening (canonical broker unit
`Type=notify`, `Group=wem`, `SupplementaryGroups=root`, bounded restart, fail-closed
metadata/full-write/durability ordering and isolated synthetic qualification), use
`docs/qualification-pilot-m4-04.md`.

## 6. Boundaries

DIRECT-WG is the first EE pilot candidate. DIRECT-AWG and DIALER-WG passive monitoring is
allowed architecturally but requires separate production qualification; automatic changes
remain disabled. No production qualification is implied by this guide or by synthetic/local
qualification evidence. Router portability (Keenetic/Netcraze/Entware/KAS) is deferred only.
