# WEM M4-03 Qualification Pilot Guide — Privilege-Separated Transactional Maintenance

**NOT PRODUCTION QUALIFIED.** This guide accompanies the WEM-M4-03 qualification
package. It documents the exact OWNER commands for the controlled transition to
`AUTO_MAINTENANCE` on the EE VPS. MultiTool/the agent performs no SSH, no production
reload, no endpoint replacement and no rollback in production. All commands below
are run by the OWNER; `AUTO_MAINTENANCE` requires a separate explicit **OWNER GO**.

Scope of the first automatic pilot: one explicitly configured `DIRECT-WG` proxy
(for example `WARP-WG-EE-1`), `server`/`port` only, at most one replacement per cycle
and per 24 h. `DIRECT-AWG` and `DIALER-WG` stay observation-only. Healthy endpoints
are never replaced for latency, common degradation blocks replacement, and
GEODEMA/reserve connections and the AUTO-EXIT order are never modified by WEM.

## 0. Known qualification constraints

- WARPScout v0.19.0 works with unprivileged user, empty capabilities, no TUN device,
  no raw sockets and `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`.
- WARPScout v0.19.0 **crashes with SIGSEGV under `MemoryDenyWriteExecute=yes`**.
  The updated `wem-maintenance.service` template therefore does not enable it. If an
  existing OWNER override sets `MemoryDenyWriteExecute=yes`, remove that line before
  running the transactional maintenance unit. Do not re-enable it for units that
  execute WARPScout.
- The production Mihomo config is `root:root 0600`. Unprivileged `wem` must not read or
  write it directly; the small root `wem-config-broker.service` performs all reads,
  backups and endpoint-only writes over a peer-verified Unix socket.
- Size limits: `transaction` in `wem.json` allows `broker_socket` (absolute path);
  `maintenance.cycle_time_budget_s` (30..3000, default 480) bounds active Scout work
  within the unit `TimeoutStartSec=600s`.
- All 189 tests, the real Mihomo v1.19.36 loopback lab (7 scenarios) and the WARPScout
  sandbox qualification passed in the WEM-M4-03 lab. Python 3.12 runtime remains
  `NOT_TESTED` (Ubuntu 24.04 package `python3-yaml` 6.0.1 was verified via pure-Python
  sources on 3.8.13); production evidence remains `PRODUCTION_QUALIFIED=false` until
  the OWNER completes the staged checks below.

## 1. Read-only preflight

```bash
hostnamectl --static; id; date -u; timedatectl
systemctl is-active wem-monitor.timer wem-maintenance.timer wem-config-broker.service || true
systemctl cat wem-monitor.service wem-maintenance.service 2>/dev/null
systemctl cat wem-maintenance.service | grep -E 'ExecStart|MemoryDenyWriteExecute|PYTHONPATH|TimeoutStartSec'
systemctl list-timers --all --no-pager | grep -E 'wem-(monitor|maintenance)'
sudo -u wem env PYTHONPATH=/opt/wem PYTHONDONTWRITEBYTECODE=1 \
  /usr/bin/python3 -m wem version
sudo -u wem env PYTHONPATH=/opt/wem PYTHONDONTWRITEBYTECODE=1 \
  /usr/bin/python3 -m wem config validate --config /etc/wem/wem-pilot.json --json
sudo -u wem env PYTHONPATH=/opt/wem PYTHONDONTWRITEBYTECODE=1 \
  /usr/bin/python3 -m wem status --config /etc/wem/wem-pilot.json --live --json
sudo -u wem env PYTHONPATH=/opt/wem PYTHONDONTWRITEBYTECODE=1 \
  /usr/bin/python3 -m wem history --config /etc/wem/wem-pilot.json --live --window 24h --json
sudo sqlite3 "file:/var/lib/wem/wem.sqlite3?mode=ro" \
  "PRAGMA user_version; PRAGMA quick_check; SELECT COUNT(*) FROM observations;"
stat -c '%U:%G %a %n' /etc/wem/wem-pilot.json /etc/wem/mihomo.secret \
  /etc/wem/warpscout-account.json /var/lib/wem/wem.sqlite3 /etc/mihomo/config.yaml
sudo sha256sum /etc/mihomo/config.yaml
sha256sum /opt/wem/bin/warpscout   # must be 43bcae80394625ac015a202065c72083600c9686196d3955aa317d7922cebc80
sha256sum /proc/net/route /proc/net/ipv6_route
free -m; df -h /var/lib/wem /etc/mihomo; du -sh /var/lib/wem
sysctl net.ipv4.ping_group_range
```

Record before-values: Mihomo config SHA-256, route fingerprints, DB row counts, Mihomo
PID (`pgrep -x mihomo`), selected exit, timer status. Stop if any expected unit is
failed, DB `quick_check != ok`, config ownership/permissions changed, or WARPScout
binary hash differs.

## 2. Controlled WARPScout check (no Mihomo change)

```bash
sudo -u wem /opt/wem/bin/warpscout version        # expect 0.19.0
# Sandbox smoke in a transient unit shaped like wem-maintenance.service (no MDWE):
sudo systemd-run --wait --pipe --collect --unit=wem-warpscout-check \
  -p User=wem -p Group=wem -p NoNewPrivileges=yes -p CapabilityBoundingSet= \
  -p ProtectSystem=strict -p ProtectHome=true -p PrivateDevices=true -p PrivateTmp=true \
  -p RestrictAddressFamilies="AF_UNIX AF_INET AF_INET6" \
  -p ReadOnlyPaths=/etc/wem /opt/wem \
  /opt/wem/bin/warpscout version
# Single-target bounded check against the CURRENT selected endpoint (no scan pools):
timeout 90s sudo -u wem /opt/wem/bin/warpscout scan -p wg -P -no-report -t 2 \
  -stream-json -a /etc/wem/warpscout-account.json \
  -target <CURRENT_ENDPOINT_IP> -port <CURRENT_ENDPOINT_PORT> | head -c 65536
echo "exit=${PIPESTATUS[0]}"    # 0 with working endpoint, 1 when no working endpoint
```

Expected: JSON schema v1 stream ending with `{"event":"done","result":...}`; no token,
private key or account content in the output; account file unchanged. Do not run a full
pool scan from the pilot tier without OWNER decision. Confirm the unit property:

```bash
systemctl show wem-maintenance.service -p MemoryDenyWriteExecute -p NoNewPrivileges \
  -p CapabilityBoundingSet -p ProtectSystem -p ProtectHome -p RestrictAddressFamilies
```

`MemoryDenyWriteExecute` must be `no` for the unit that invokes WARPScout.

## 3. Functional traffic check (no configuration change)

Check that the current selected exit (WARP-WG-EE-1) still passes traffic through the
existing Mihomo mixed port (replace `<MIXED_PORT>` from the Mihomo config):

```bash
curl -sS --max-time 8 -x http://127.0.0.1:<MIXED_PORT> https://www.cloudflare.com/cdn-cgi/trace | head -20
pgrep -x mihomo
```

Expect a trace with `warp=on` (or the expected egress marker) and the same Mihomo PID.
Record the current selected proxy (`wem status --live --json` or Mihomo API) and do not
change the selection. Do not stop/restart Mihomo and do not create artificial failures.

## 4. Safe transaction qualification (DRY_RUN with broker)

OWNER installs the root config broker and runs transactional DRY_RUN. WEM stays in
`DRY_RUN`; no file write, no backup, no Mihomo reload.

### 4.1 Install/verify the release and broker

```bash
sha256sum -c wem-0.4.0-mvp4-m4-03.tar.gz.sha256
tar -xzf wem-0.4.0-mvp4-m4-03.tar.gz
sudo rm -rf /opt/wem.wem-prev && sudo mv /opt/wem /opt/wem.wem-prev
sudo install -d -o root -g root -m 0755 /opt/wem
sudo cp -a wem-0.4.0-mvp4-m4-03/. /opt/wem/
sudo install -o root -g root -m 0755 /opt/wem/libexec/wem-config-broker.py /opt/wem/libexec/wem-config-broker.py
sudo -u wem env PYTHONPATH=/opt/wem PYTHONDONTWRITEBYTECODE=1 \
  /usr/bin/python3 -m wem version
```

Create `/etc/wem/wem-broker.json` (`root:root 0600`) with the real managed values
(never copy real IPs/keys into public notes):

```bash
sudo tee /etc/wem/wem-broker.json >/dev/null <<'JSON'
{
  "schema_version": 1,
  "socket_path": "/run/wem/config-broker.sock",
  "socket_mode": 432,
  "socket_group": "wem",
  "allowed_uid": <UID_OF_WEM>,
  "config_path": "/etc/mihomo/config.yaml",
  "proxy_name": "WARP-WG-EE-1",
  "backup_dir": "/var/lib/wem-broker/backups",
  "owner_uid": 0,
  "owner_gid": 0,
  "max_config_bytes": 4194304
}
JSON
sudo chown root:root /etc/wem/wem-broker.json
sudo chmod 0600 /etc/wem/wem-broker.json
```

Install the broker unit (set `ReadWritePaths` to the directory of `config_path`):

```bash
sudo install -o root -g root -m 0644 /opt/wem/systemd/wem-config-broker.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemd-analyze verify /etc/systemd/system/wem-config-broker.service
sudo systemctl enable --now wem-config-broker.service
sudo systemctl status wem-config-broker.service --no-pager
sudo -u wem env PYTHONPATH=/opt/wem PYTHONDONTWRITEBYTECODE=1 /usr/bin/python3 - <<'PY'
from wem.config_broker import ConfigBrokerClient
c = ConfigBrokerClient("/run/wem/config-broker.sock")
print(c.request({"op": "status"}))   # hashes/metadata only; no config content
PY
```

### 4.2 Build DRY_RUN pilot config and validate

Start from `examples/wem_config_v4_synthetic_dry_run.json`. Keep real names locally;
set `maintenance.mode="DRY_RUN"`, `maintenance.enabled=true`,
`maintenance.active_checks_enabled=true`, `auto_maintenance_enabled=false`, and add:

```json
"transaction": {
  "config_path": "/etc/mihomo/config.yaml",
  "proxy_name": "WARP-WG-EE-1",
  "backup_dir": "/var/lib/wem-broker/backups",
  "owner_uid": 0,
  "owner_gid": 0,
  "functional_repeats": 2,
  "broker_socket": "/run/wem/config-broker.sock"
}
```

Also set `maintenance.cycle_time_budget_s` (e.g. `450`) and keep
`common_failure_min_proxies=2`, `sustained_failure_min_duration_s=900`,
`sustained_failure_min_windows=3`, `active_failure_repeats=3`, `cooldown_s=1800`.

```bash
sudo -u wem env PYTHONPATH=/opt/wem PYTHONDONTWRITEBYTECODE=1 \
  /usr/bin/python3 -m wem config validate --config /etc/wem/wem-pilot.json --json
```

Update the maintenance unit/override so ExecStart is the transactional entrypoint and
remove `MemoryDenyWriteExecute=yes`:

```bash
sudo systemctl cat wem-maintenance.service
# Ensure effective ExecStart is:
#   /usr/bin/python3 -m wem maintenance run --config /etc/wem/wem-pilot.json --json
# and remove MemoryDenyWriteExecute=yes from any override.
sudo install -o root -g root -m 0644 /opt/wem/systemd/wem-maintenance.service /etc/systemd/system/
# If you keep a separate wem-pilot.json override, set ExecStart to the line above.
sudo systemctl daemon-reload
sudo systemd-analyze verify /etc/systemd/system/wem-maintenance.service
```

### 4.3 Transactional DRY_RUN smoke (no mutation)

```bash
BEFORE=$(sudo sha256sum /etc/mihomo/config.yaml | awk '{print $1}')
sudo -u wem env PYTHONPATH=/opt/wem PYTHONDONTWRITEBYTECODE=1 \
  /usr/bin/python3 -m wem maintenance run --config /etc/wem/wem-pilot.json --json > /tmp/wem-m4-03-dryrun.json; echo "exit=$?"
sudo -u wem cat /tmp/wem-m4-03-dryrun.json | head -c 6000
AFTER=$(sudo sha256sum /etc/mihomo/config.yaml | awk '{print $1}')
test "$BEFORE" = "$AFTER" && echo "CONFIG_UNCHANGED"
sudo sqlite3 "file:/var/lib/wem/wem.sqlite3?mode=ro" \
  "SELECT stage,outcome,reason_code FROM maintenance_transactions ORDER BY transaction_id DESC LIMIT 3;"
sudo ls -la /var/lib/wem-broker/backups 2>/dev/null || true   # must stay empty in DRY_RUN
```

Expected: `mode=DRY_RUN`, `automatic_changes_allowed=false`, `production_qualified=false`;
outcome `NO_ACTION`/`BLOCKED` or `DRY_RUN_VALIDATED` (validated candidate diff only);
config SHA unchanged; no backup file; no Mihomo API apply/reload. Run the maintenance
unit once and inspect journal:

```bash
sudo systemctl start wem-maintenance.service
systemctl status wem-maintenance.service --no-pager
journalctl -u wem-maintenance.service -n 80 --no-pager
```

Stop criteria: any config change, any backup created in DRY_RUN, any `PUT /configs` or
proxy delay probe in logs/report, or exit code 4/5/2 — stop and report; do not enable
AUTO.

## 5. Enable AUTO_MAINTENANCE — ONLY after a separate OWNER GO

```bash
sudo systemctl stop wem-maintenance.timer
sudo sqlite3 /var/lib/wem/wem.sqlite3 ".backup '/root/wem-pre-auto.sqlite3'"
sudo chmod 0600 /root/wem-pre-auto.sqlite3
sudo cp -p /etc/mihomo/config.yaml /root/mihomo-config-pre-auto.yaml
sudo chmod 0600 /root/mihomo-config-pre-auto.yaml
sudo cp -p /etc/wem/wem-pilot.json /root/wem-pilot-pre-auto.json
sudo chmod 0600 /root/wem-pilot-pre-auto.json
```

Edit `/etc/wem/wem-pilot.json`: `maintenance.mode="AUTO_MAINTENANCE"`,
`maintenance.auto_maintenance_enabled=true` (and keep `enabled=true`,
`active_checks_enabled=true`). Validate:

```bash
sudo -u wem env PYTHONPATH=/opt/wem PYTHONDONTWRITEBYTECODE=1 \
  /usr/bin/python3 -m wem config validate --config /etc/wem/wem-pilot.json --json
```

Run one manual unit start (not the timer first) and inspect the report/journal/status:

```bash
sudo systemctl start wem-maintenance.service
systemctl status wem-maintenance.service --no-pager
journalctl -u wem-maintenance.service -n 120 --no-pager
sudo -u wem env PYTHONPATH=/opt/wem PYTHONDONTWRITEBYTECODE=1 \
  /usr/bin/python3 -m wem status --config /etc/wem/wem-pilot.json --live --json
sudo sqlite3 "file:/var/lib/wem/wem.sqlite3?mode=ro" \
  "SELECT transaction_id,stage,outcome,reason_code,rollback_result,new_server,new_port FROM maintenance_transactions ORDER BY transaction_id DESC LIMIT 5;"
sudo ls -la /var/lib/wem-broker/backups
```

If outcome is `NO_ACTION`/`BLOCKED`, verify the reason is expected (healthy/common guard/
unknown/cooldown). If a transaction occurs: verify `stage=COMMITTED`, only the managed
proxy `server`/`port` changed, Mihomo PID unchanged, selected exit healthy, history
preserved (`wem status --live`). Only then re-enable the timer:

```bash
sudo systemctl enable --now wem-maintenance.timer
systemctl list-timers wem-maintenance.timer --no-pager
```

## 6. Emergency disable (never touch Mihomo)

```bash
sudo systemctl stop wem-maintenance.timer wem-maintenance.service
sudo systemctl disable wem-maintenance.timer
# If wem-config-broker.service must also stop accepting requests:
sudo systemctl stop wem-config-broker.service
systemctl is-active wem-monitor.timer   # monitoring can continue (passive)
```

Optionally switch config back to DRY_RUN (`mode="DRY_RUN"`,
`auto_maintenance_enabled=false`) and re-validate. Preserve `/var/lib/wem/`,
`/var/lib/wem-broker/` and journal logs for analysis. Do not run `systemctl restart mihomo`
to disable WEM.

## 7. Full recovery

### 7.1 Inspect the latest transaction (read-only)

```bash
sudo sqlite3 "file:/var/lib/wem/wem.sqlite3?mode=ro" \
  "SELECT transaction_id,proxy_name,stage,outcome,reason_code,rollback_result,backup_path,original_sha256,candidate_sha256 FROM maintenance_transactions ORDER BY transaction_id DESC LIMIT 3;"
sudo sha256sum /etc/mihomo/config.yaml
sudo sqlite3 "file:/var/lib/wem/wem.sqlite3?mode=ro" \
  "SELECT instance_id,proxy_name,block_code,reason_redacted,active FROM automation_blocks WHERE active=1;"
```

### 7.2 Restore the managed config if needed (OWNER, root)

If the current config SHA equals `candidate_sha256` and `backup_path` exists with
SHA-256 equal to `original_sha256`:

```bash
sudo sha256sum '<BACKUP_PATH>'   # must equal original_sha256 from the journal
sudo install -o root -g root -m 0600 '<BACKUP_PATH>' /etc/mihomo/config.yaml.wem-restore
sudo mv /etc/mihomo/config.yaml.wem-restore /etc/mihomo/config.yaml
sudo sha256sum /etc/mihomo/config.yaml   # must equal original_sha256
```

Reload the restored config through the loopback Mihomo API without exposing the secret
in the process list:

```bash
sudo -u wem /usr/bin/python3 - <<'PY'
import json, urllib.request
secret = open("/etc/wem/mihomo.secret", "rb").read().decode("utf-8").strip()
body = json.dumps({"path": "/etc/mihomo/config.yaml"}).encode("utf-8")
req = urllib.request.Request("http://127.0.0.1:9090/configs", data=body, method="PUT",
    headers={"Authorization": "Bearer " + secret, "Content-Type": "application/json"})
print("PUT /configs ->", urllib.request.urlopen(req, timeout=5).status)
PY
```

Verify: Mihomo PID unchanged, selected exit healthy, traffic trace passes, WEM
`monitor once --live` stores fresh observations. Clear the automation block only after
verification:

```bash
sudo sqlite3 /var/lib/wem/wem.sqlite3 \
  "UPDATE automation_blocks SET active=0, cleared_at_ns=strftime('%s','now')*1000000000 WHERE active=1;"
```

### 7.3 Full rollback to the previous WEM release

1. Stop/disable WEM timers and `wem-config-broker.service` (never stop Mihomo).
2. Preserve current DB and broker backups under `0600`.
3. Restore `/opt/wem` from `/opt/wem.wem-prev`, restore `/root/wem-pre-auto.sqlite3`
   to `/var/lib/wem/wem.sqlite3` (remove stale `-wal`/`-shm`, preserve `wem:wem 0600`),
   restore `/etc/wem/wem-pilot.json` from `/root/wem-pilot-pre-auto.json`.
4. Restore `/etc/mihomo/config.yaml` from `/root/mihomo-config-pre-auto.yaml` if it
   changed after the backup, then reload via the loopback API above and verify.
5. Validate config, run one manual `monitor once --live`, then re-enable only the
   OWNER-approved timers.

Never modify GEODEMA or other reserve connections, the AUTO-EXIT order, keys, DNS, MTU
or routes as part of a WEM rollback.
