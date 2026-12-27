# WEM M4-04 Qualification Pilot Guide — Production Findings and Atomic Write Hardening

**NOT PRODUCTION QUALIFIED.** This guide supplements `docs/qualification-pilot-m4-03.md`.
It documents the production findings F01–F05 from the EE VPS M4-03 pilot and the
OWNER commands to adopt the M4-04 package safely. The agent performed no SSH, no
production reload, no endpoint replacement and no rollback. `AUTO_MAINTENANCE`
still requires a separate explicit OWNER GO.

Scope unchanged: one configured `DIRECT-WG` proxy, `server`/`port` only, at most one
replacement per cycle and 24 h; `DIRECT-AWG`/`DIALER-WG` observation-only; healthy
endpoints, common degradation, insufficient evidence, reserve connections and the
AUTO-EXIT order are protected. `PRODUCTION_QUALIFIED=false`.

## 1. What changed in M4-04 (fixes for OWNER_PROVIDED findings)

### F01 — broker systemd startup / socket readiness
- Canonical `systemd/wem-config-broker.service` is now:
  `Type=notify`, `User=root`, **`Group=wem`**, **`SupplementaryGroups=root`**,
  empty `CapabilityBoundingSet`, `NoNewPrivileges=true`,
  `Restart=on-failure`, `RestartSec=2s`, `RestartPreventExitStatus=2`,
  `StartLimitIntervalSec=60`, `StartLimitBurst=5`, `TimeoutStartSec=15s`.
- Why: root with empty capabilities has no `CAP_CHOWN`. With `Group=wem` the broker
  creates `/run/wem/config-broker.sock` with gid `wem` (primary group) and verifies
  `uid/gid/mode`; no `os.chown(socket, ...)` to wem is needed. With
  `SupplementaryGroups=root`, the root-owned temp/backup files (created with gid wem)
  can be `chgrp`'d to root, preserving `root:root 0600` without CAP_CHOWN.
  This was verified with real kernel permission checks in an unprivileged user
  namespace with `CapEff=0`, `CapBnd=0`, `NoNewPrivs=1`:
  `lab/rights_supplementary_test.py` → all checks PASS.
- `bind()` in `wem/config_broker.py` now verifies socket metadata, removes a failed
  socket on error, and the broker sends `sd_notify(READY=1)` only after bind+verify.
  Bounded restart stops a permission/config loop instead of endless restarts.
- The temporary EE workaround (`Group=root`, `Restart=no`) must be removed from any
  override; the canonical unit supersedes it.

### F02 — fail-closed metadata
- `apply_adapter.py` no longer ignores `os.fchmod`/`os.fchown` errors:
  failures raise `CONFIG_METADATA_FAILED` before `os.replace`; metadata is verified
  through `os.fstat` (`uid/gid/mode`, expected `root:root 0600`) and post-write
  `lstat`; mismatches raise `CONFIG_METADATA_MISMATCH`. The temp file is removed on
  any pre-replace error. No new capabilities are granted.

### F03 — complete writes
- `_write_all()` loops until all bytes are written, retries `EINTR`, rejects zero or
  invalid short-write results (`CONFIG_WRITE_FAILED`); the temp file size and SHA-256
  are verified before replace (`CONFIG_TEMP_VERIFY_FAILED`). Backup writes use the
  same full-write path.

### F04 — durability and CAS ordering
Sequence: full write → fchmod/fchown → fstat verify → fsync → temp size/SHA-256
verify → **final CAS** (`read_sha256` immediately before replace) → `os.replace` →
strict directory fsync → post-write metadata/readback verify. Errors after replace
are raised (`CONFIG_DIR_FSYNC_FAILED`, `CONFIG_READBACK_MISMATCH`,
`CONFIG_METADATA_MISMATCH`) so the transaction rolls back or blocks; never a false
`NO_CHANGE`. Backups: full write, mode/owner verify, fsync, readback SHA, dir fsync,
cleanup on failure.
Residual risk: POSIX has no atomic CAS+rename. A concurrent external writer can
race between final CAS and `os.replace`. Operators must keep the managed config
single-writer (WEM broker) and not edit it during apply; CAS + post-write checks
detect ordinary external modifications and block/rollback.

### F05 — isolated operational qualification (lab)
- `lab/broker_sandbox_qualification.py` runs `lab/broker_qualification_workload.py`
  on a synthetic YAML only under:
  1. a real systemd user-manager transient service with the supported hardening
     (`NoNewPrivileges`, `MemoryDenyWriteExecute`, `RestrictAddressFamilies=AF_UNIX
     AF_INET AF_INET6`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`,
     `ReadWritePaths`);
  2. an unprivileged user namespace with all capabilities cleared, mapping
     uid0→500 / gid0→500 (synthetic root:root) and gid1→100000 (wem-like primary
     group "bin"), supplementary root group.
  Checks: backup, apply, restore, `root:root 0600` preservation, CAS mismatch,
  short write (failing and chunked success), fchmod/fchown/fsync failures,
  cleanup, no extra changes, broker restart/recovery (stale socket, crash with
  candidate on disk, restore from backup). All checks PASS in
  `evidence/broker-sandbox-qualification.json`.

## 2. OWNER rollout on EE VPS (after independent acceptance)

```bash
# 1. Verify release and keep a rollback copy.
sha256sum -c wem-0.4.0-mvp4-m4-04.tar.gz.sha256
tar -xzf wem-0.4.0-mvp4-m4-04.tar.gz
sudo rm -rf /opt/wem.wem-prev && sudo mv /opt/wem /opt/wem.wem-prev
sudo install -d -o root -g root -m 0755 /opt/wem
sudo cp -a wem-0.4.0-mvp4-m4-04/. /opt/wem/
sudo -u wem env PYTHONPATH=/opt/wem PYTHONDONTWRITEBYTECODE=1 \
  /usr/bin/python3 -m wem version

# 2. Install canonical broker unit; remove obsolete OWNER override lines
#    (Group=root / Restart=no) and keep /etc/wem/wem-broker.json (0600 root:root).
sudo install -o root -g root -m 0644 /opt/wem/systemd/wem-config-broker.service /etc/systemd/system/
sudo systemctl cat wem-config-broker.service wem-config-broker.service.d/* 2>/dev/null
# remove any drop-in that sets Group=root or Restart=no; then:
sudo systemctl daemon-reload
sudo systemd-analyze verify /etc/systemd/system/wem-config-broker.service
sudo systemctl restart wem-config-broker.service
systemctl show wem-config-broker.service -p Type -p User -p Group -p SupplementaryGroups \
  -p CapabilityBoundingSet -p NoNewPrivileges -p Restart -p RestartSec \
  -p StartLimitBurst -p StartLimitIntervalSec -p NRestarts -p ActiveState
sudo stat -c '%U:%G %a %n' /run/wem/config-broker.sock   # expect root:wem 660
sudo systemctl is-active wem-config-broker.service
```

Expected: `Type=notify`, `Group=wem`, `SupplementaryGroups=root`, `Restart=on-failure`,
`NRestarts=0`, `ActiveState=active`, socket `root:wem 660`. Readiness is proven by
`sd_notify(READY=1)` after bind/verification; a bind/ownership mismatch fails the
unit and stops after bounded retries (no restart loop).

```bash
# 3. Verify broker clients (status/read_sha only; no config content returned).
sudo -u wem env PYTHONPATH=/opt/wem PYTHONDONTWRITEBYTECODE=1 /usr/bin/python3 - <<'PY'
from wem.config_broker import ConfigBrokerClient
c = ConfigBrokerClient("/run/wem/config-broker.sock")
print(c.request({"op": "status"}))
print(c.request({"op": "read_sha"}))
PY
# nobody and root clients must be denied (peer uid check):
sudo -u nobody env PYTHONPATH=/opt/wem PYTHONDONTWRITEBYTECODE=1 /usr/bin/python3 -c \
  'from wem.config_broker import ConfigBrokerClient; ConfigBrokerClient("/run/wem/config-broker.sock").request({"op":"status"})' || true
sudo env PYTHONPATH=/opt/wem PYTHONDONTWRITEBYTECODE=1 /usr/bin/python3 -c \
  'from wem.config_broker import ConfigBrokerClient; ConfigBrokerClient("/run/wem/config-broker.sock").request({"op":"status"})' || true
```

```bash
# 4. Verify YAML ownership/mode is unchanged and run transactional DRY_RUN.
sudo stat -c '%U:%G %a' /etc/mihomo/config.yaml    # expect root:root 600
BEFORE=$(sudo sha256sum /etc/mihomo/config.yaml | awk '{print $1}')
sudo -u wem env PYTHONPATH=/opt/wem PYTHONDONTWRITEBYTECODE=1 \
  /usr/bin/python3 -m wem config validate --config /etc/wem/wem-pilot.json --json
sudo -u wem env PYTHONPATH=/opt/wem PYTHONDONTWRITEBYTECODE=1 \
  /usr/bin/python3 -m wem maintenance run --config /etc/wem/wem-pilot.json --json > /tmp/wem-m4-04-dryrun.json
AFTER=$(sudo sha256sum /etc/mihomo/config.yaml | awk '{print $1}')
test "$BEFORE" = "$AFTER" && echo CONFIG_UNCHANGED
sudo ls -la /var/lib/wem-broker/backups 2>/dev/null || true  # must stay empty in DRY_RUN
```

Stop criteria: any config/permission change in DRY_RUN, any temp file
(`.wem-tx-*.tmp`) left in the config directory, backup created in DRY_RUN, broker
restart loop, or `MemoryDenyWriteExecute=yes` in `wem-maintenance.service` (keep it
absent for WARPScout) — stop and report; do not enable AUTO.

```bash
# 5. AUTO_MAINTENANCE remains disabled until separate OWNER GO.
# Emergency disable:
sudo systemctl stop wem-maintenance.timer wem-maintenance.service
sudo systemctl disable wem-maintenance.timer
sudo systemctl stop wem-config-broker.service
# Full recovery: see docs/qualification-pilot-m4-03.md §7 (same journal/backup/reload).
```

The M4-03 pilot instructions for preflight, controlled WARPScout check, functional
traffic check, AUTO GO gate, emergency disable and full recovery remain valid; apply
the corrected broker unit and readiness checks above.
