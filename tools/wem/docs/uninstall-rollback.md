# Uninstall and Rollback Guide — WEM 0.2.0-mvp2

**NOT PRODUCTION QUALIFIED.** Operator guide only; MultiTool does not execute uninstall or
deployment. Default behavior preserves the history database; deleting history is an explicit
operator decision.

## 1. Pilot rollback (quick, non-destructive)

```bash
sudo systemctl stop wem-monitor.timer
sudo systemctl disable wem-monitor.timer
sudo systemctl stop wem-monitor.service   # if active/queued
sudo systemctl status wem-monitor.timer wem-monitor.service --no-pager
```

- Do **not** restart/modify Mihomo; WEM never changes Mihomo configuration and rollback
  does not require touching it.
- Keep `/var/lib/wem/wem.sqlite3` (and WAL/SHM if present) for analysis.
- Optionally preserve journal: `journalctl -u wem-monitor.service > /root/wem-journal.txt`.
- If timer/service units were installed, leave or remove them later; no automatic cleanup
  or firewall/route/DNS changes are performed by WEM.

## 2. Full uninstall (preserves DB by default)

```bash
sudo systemctl stop wem-monitor.timer wem-monitor.service 2>/dev/null || true
sudo systemctl disable wem-monitor.timer 2>/dev/null || true
sudo rm -f /etc/systemd/system/wem-monitor.timer /etc/systemd/system/wem-monitor.service
sudo systemctl daemon-reload
# Application and configuration/secret:
sudo rm -rf /opt/wem
sudo rm -f /etc/wem/wem.json /etc/wem/mihomo.secret
sudo rmdir /etc/wem 2>/dev/null || true
# History is PRESERVED by default:
#   /var/lib/wem/ remains intact for analysis/backup.
# Service user/group removal (only if nothing else uses them):
sudo userdel wem 2>/dev/null || true
sudo groupdel wem 2>/dev/null || true
```

Explicit history deletion (only after backup/OWNER decision; never default):

```bash
# Optional backup first (service stopped):
sudo sqlite3 /var/lib/wem/wem.sqlite3 ".backup '/root/wem-backup-$(date +%F).sqlite3'"
# Then explicit purge:
sudo rm -rf /var/lib/wem
```

## 3. Cleanup boundaries

- WEM does not modify Mihomo configuration, Mihomo service, firewall, routing, DNS or TUN.
  Uninstall must not touch them.
- Secret rotation if the secret file was handled by others is operator-owned; deleting
  `/etc/wem/mihomo.secret` removes WEM's copy only.
- No central server or remote storage exists; uninstall affects only this host.
- Keep documented SHA-256/manifest evidence outside host if analysis is needed.
