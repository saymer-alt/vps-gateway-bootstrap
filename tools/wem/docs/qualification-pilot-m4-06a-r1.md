# WEM-M4-06A-R1 — cold-boot transactional Maintenance runbook (OWNER)

Status: `READY_FOR_INDEPENDENT_ACCEPTANCE`; `PRODUCTION_QUALIFIED=false`;
`PRODUCTION_AUTOMATIC_CHANGES_ALLOWED=false`. `AUTO_MAINTENANCE` stays disabled;
`DRY_RUN` remains default. No production access or reboot was performed by the agent.

## Deployment layout

- Previous accepted release: `/opt/wem.wem-prev` (M4-04/M4-05); new release:
  `/opt/wem` with `wem-0.4.0-mvp4-m4-06a-r1.tar.gz` SHA-256 verified.
- Broker: `systemd/wem-config-broker.service` (root, `Type=notify`, static; no
  `StateDirectory=`; `/var/lib/wem-broker` `root:root 0700`; backups `root:root 0700`,
  files `root:root 0600`).
- Transactional dependency drop-in (only when `transaction.broker_socket` is configured):
  `/etc/systemd/system/wem-maintenance.service.d/10-broker.conf`
  ```
  [Unit]
  Requires=wem-config-broker.service
  After=wem-config-broker.service
  ```
- Broker remains static: systemd starts it on demand through Maintenance's `Requires=`.
  Its existing `Type=notify` + `TimeoutStartSec=15s` provides bounded readiness
  (`READY=1`); `After=` makes Maintenance wait for it. Base
  `wem-maintenance.service` has no global broker dependency (direct-file configs and
  Monitor remain independent).

## OWNER migration / verification commands

```bash
sudo systemctl stop wem-maintenance.timer wem-maintenance.service wem-config-broker.service
sudo install -d -o root -g root -m 0700 /var/lib/wem-broker
sudo chown -R root:root /var/lib/wem-broker   # M4-04 -> M4-05 StateDirectory repair
# replace /opt/wem and canonical units after SHA-256 verification
sudo install -D -m 0644 /opt/wem/systemd/wem-maintenance-broker.conf /etc/systemd/system/wem-maintenance.service.d/10-broker.conf
sudo systemctl daemon-reload
sudo systemd-analyze verify /etc/systemd/system/wem-maintenance.service /etc/systemd/system/wem-maintenance.service.d/10-broker.conf
systemctl list-dependencies wem-maintenance.service
sudo systemctl start wem-config-broker.service
systemctl show wem-config-broker.service -p ActiveState -p SubState -p NRestarts -p Type
sudo stat -c '%U:%G %a %n' /run/wem/config-broker.sock /var/lib/wem-broker /var/lib/wem-broker/backups 2>/dev/null || true
```

For a cold-boot proof, after an OWNER-approved reboot verify broker active, Maintenance
timer active, socket `root:wem 660`, `NRestarts=0`, scheduled Maintenance exit 0/3 and
journal without `INTERNAL_ERROR`; then check Mihomo SHA-256 unchanged and backups still
`root:root 0600` in `root:root 0700`. Record actual journal/boot evidence; static unit
check alone is not a reboot lab PASS.

Direct CLI fail-closed check (with broker stopped):
```bash
sudo systemctl stop wem-config-broker.service
python3 -m wem maintenance run --config /etc/wem/wem-pilot-v4.json --json
# expect outcome=BLOCKED, exit 3, transaction.reason_codes=["BROKER_UNAVAILABLE"], errors code BROKER_UNAVAILABLE
# Mihomo YAML must remain byte-for-byte unchanged; Monitor timer remains active.
sudo systemctl start wem-config-broker.service
```

Rollback: stop Maintenance timer/broker, restore `/opt/wem.wem-prev` and previous units,
remove `/etc/systemd/system/wem-maintenance.service.d/10-broker.conf` if present,
`sudo systemctl daemon-reload`; preserve `/var/lib/wem-broker/backups`, recheck ownership,
re-enable only OPERATOR-approved timers. Mihomo is untouched.
