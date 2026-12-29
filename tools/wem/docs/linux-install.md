# WEM Linux Installation Guide (0.2.0-mvp2, MONITOR_ONLY)

**NOT PRODUCTION QUALIFIED.** This guide prepares an operator-controlled pilot on one Linux
VPS. WEM never modifies Mihomo configuration, never opens firewall ports, never runs Scout,
never changes endpoints and never performs automatic changes
(`automatic_changes_allowed=false`). No Git, pip, Docker or external Python libraries are
required: Python 3.8+ and, for MVP-4 managed YAML transactions, `PyYAML>=5.4`
(verified 5.4.1; Ubuntu 24.04 `python3-yaml` 6.0.1-2build2; this is an explicit
deployment contract change from MVP-3 stdlib-only). If `PyYAML` is missing, YAML
operations fail closed with `YAML_DEPENDENCY_MISSING`; passive monitoring/DRY_RUN
without managed YAML does not need it. Install the distribution package only:
`sudo apt-get install -y python3-yaml` (Ubuntu 24.04) or `sudo dnf install -y
python3-pyyaml` (ROSA/RHEL-like); do not use global pip or `--break-system-packages`.
See `deployment-contract.md` and `mvp4-upgrade-guide.md` for backup, migration and
rollback contract.

## 1. Layout

| Path | Contents | Permissions |
|---|---|---|
| `/opt/wem/` | Release application (`wem/`, docs, systemd templates, synthetic examples) | `root:root 0755`, read-only to service |
| `/etc/wem/` | Configuration directory | `root:wem 0750` |
| `/etc/wem/wem.json` | Schema v2 operator configuration | `root:wem 0640` |
| `/etc/wem/mihomo.secret` | Loopback Mihomo API secret (if API uses auth) | `root:wem 0640`, no world bits |
| `/var/lib/wem/` | SQLite history, WAL/SHM and monitor lock | `wem:wem 0700` |
| `/var/lib/wem/wem.sqlite3` | SQLite database (created by WEM) | `wem:wem 0600` |
| systemd units | `wem-monitor.service`, `wem-monitor.timer` (not installed by MultiTool) | installed only by OWNER |

Ordinary monitoring runs as unprivileged service user `wem` and does **not** need root.
Root/admin is used only by OWNER for initial user/application/configuration/unit installation.

## 2. Administrative installation (OWNER, future authorized stage)

Run only on the target VPS after separate OWNER GO. This guide is not executed by MultiTool.

1. **Install release archive (verify checksum first):**
   ```bash
   sha256sum -c wem-0.2.0-mvp2.sha256   # or compare published SHA-256
   tar -xzf wem-0.2.0-mvp2.tar.gz
   sudo install -d -o root -g root -m 0755 /opt/wem
   sudo cp -a wem-0.2.0-mvp2/. /opt/wem/
   ```
   The release archive contains `wem/`, `README.md`, `RELEASE-NOTES.md`, `LICENSE`,
   `systemd/`, `examples/` (synthetic schema v2 config including 3-proxy example) and
   `docs/` (installation, EE pilot, uninstall/rollback, contracts).
2. **Create service user/group (distribution equivalent commands accepted):**
   ```bash
   sudo groupadd --system wem
   sudo useradd --system --gid wem --no-create-home --home-dir /var/lib/wem \
        --shell /sbin/nologin wem
   ```
3. **Create config/state directories:**
   ```bash
   sudo install -d -o root -g wem -m 0750 /etc/wem
   sudo install -d -o wem -g wem -m 0700 /var/lib/wem
   ```
4. **Create configuration from the synthetic example** (replace synthetic names/port/group/
   generation with actual values; never paste real endpoints/credentials into repository or
   support chats):
   ```bash
   sudo install -o root -g wem -m 0640 \
        /opt/wem/examples/wem_config_v2_ee_3proxies.json /etc/wem/wem.json
   sudoedit /etc/wem/wem.json
   ```
   Required OWNER inputs: actual managed proxy names, loopback Mihomo API port
   (`external-controller` on `127.0.0.1`), secret reference (file path, or explicit
   `{"type":"none"}` only if API intentionally has no secret), initial generation tokens,
   exit group name, DB path `/var/lib/wem/wem.sqlite3`, lock path `/var/lib/wem/monitor.lock`.
5. **Install secret reference if Mihomo API uses Bearer auth:**
   ```bash
   # Write the existing Mihomo API secret without exposing it in shell history/process args.
   sudo install -o root -g wem -m 0640 /dev/null /etc/wem/mihomo.secret
   # OWNER writes the secret by their established safe method, then:
   sudo chmod 0640 /etc/wem/mihomo.secret
   sudo -u wem test -r /etc/wem/mihomo.secret && echo secret-readable-by-wem
   ```
   Never pass the secret as a CLI argument; WEM reads the configured file reference only.
   Secret file must not be a symlink, must have no world bits, and must not be empty.
6. **Verify Mihomo itself is loopback-only** (`external-controller` bound to `127.0.0.1`;
   do not expose API externally; no firewall changes are required or made by WEM).

## 3. Validation and manual first run (before enabling timer)

```bash
sudo -u wem env PYTHONPATH=/opt/wem PYTHONDONTWRITEBYTECODE=1 \
  /usr/bin/python3 -m wem version
sudo -u wem env PYTHONPATH=/opt/wem PYTHONDONTWRITEBYTECODE=1 \
  /usr/bin/python3 -m wem config validate --config /etc/wem/wem.json --json
sudo -u wem env PYTHONPATH=/opt/wem PYTHONDONTWRITEBYTECODE=1 \
  /usr/bin/python3 -m wem monitor once --config /etc/wem/wem.json --live --json
```

`config validate` does not read secret contents and makes no network calls. The first monitor
run is manual; only after a successful smoke check should OWNER install/enable systemd units.

Exit codes for `monitor once`: `0` success; `3` run stored with diagnostic
degradation/suspect/unknown findings (normal diagnostic completion, not a technical failure);
`4` API failure (unavailable/auth/version/malformed/timeout/redirect); `5` storage failure;
`2` configuration/usage error; `1` internal error. A proxy degradation (exit 3) is expected
diagnostic evidence and must not cause a restart loop.

## 4. systemd units (template copy; OWNER installs later after proof)

Templates are in `/opt/wem/systemd/` and in repository `tools/wem/systemd/`. They are not
installed by the release extraction or by MultiTool. Copy only after manual smoke succeeds:

```bash
sudo install -o root -g root -m 0644 /opt/wem/systemd/wem-monitor.service /etc/systemd/system/
sudo install -o root -g root -m 0644 /opt/wem/systemd/wem-monitor.timer   /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemd-analyze verify /etc/systemd/system/wem-monitor.service /etc/systemd/system/wem-monitor.timer
```

Key properties: `Type=oneshot`, `User=wem`, `Group=wem`, `StateDirectory=wem` (0700),
`UMask=0077`, `ProtectSystem=strict`, `ProtectHome=true`, `ReadWritePaths=/var/lib/wem`,
`ReadOnlyPaths=/etc/wem /opt/wem`, no capabilities, `NoNewPrivileges=true`,
`RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`, `IPAddressDeny=any`,
`IPAddressAllow=127.0.0.1 ::1`, `SuccessExitStatus=0 3`, `Restart=no`,
`TimeoutStartSec=25s`. Timer: `OnBootSec=45s`,
`OnUnitActiveSec=30s`, `AccuracySec=1s`, `Persistent=false`. The service never needs write
access to Mihomo configuration; loopback API access remains allowed.

Do not run `systemctl enable/start` until the manual run and pre-timer checklist in
`docs/ee-pilot-guide.md` pass. WEM hardening compatibility with Python/SQLite WAL/lock/secret
reference is verified statically and documented in the pilot acceptance artifacts; systemd
runtime validation is a pilot-stage task.

## 5. Upgrade preserving history

1. `sudo systemctl stop wem-monitor.timer wem-monitor.service` (when installed).
2. Back up `/var/lib/wem/wem.sqlite3` (and WAL/SHM if present) using SQLite backup or a
   service-stopped copy.
3. Replace `/opt/wem/` application files with the new release; keep `/etc/wem/` and
   `/var/lib/wem/` unchanged.
4. Validate config, run one manual `monitor once --live`, verify status; reinstall updated
   unit templates if changed; `sudo systemctl daemon-reload`; restart timer.
No database migration is required for `0.2.0-mvp2` (`PRAGMA user_version=1`).

## 6. Safe stop and uninstall

See `docs/uninstall-rollback.md`. Short form: stop/disable WEM timer/service only; do not
restart Mihomo; history `/var/lib/wem` is preserved by default.
