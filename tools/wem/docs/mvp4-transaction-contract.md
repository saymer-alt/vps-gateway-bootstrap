# WEM MVP-4 Transaction Contract (0.4.0-mvp4, compact)

Baseline: local branch `feat/wem-mvp4` created from the exact MVP-3 candidate
`feat/wem-mvp3-wem-m3-03` HEAD `5c9128ebedd67f3d394057f1bf02904335f0b949`
(tree `80ca51379453bc83f3f2b42d72a2c5a4a62b076d`), which is not merged into remote `main`
(`cbdda9dc6275a70df9fe82abd35aa52f4b703c57`); MVP-3 changes are preserved.

Status: implemented for local synthetic/loopback laboratory verification.
**NOT PRODUCTION QUALIFIED. PRODUCTION_AUTOMATIC_CHANGES_ALLOWED=false.**
`MONITOR_ONLY` remains the default mode; `DRY_RUN` never changes configuration;
`AUTO_MAINTENANCE` requires explicit `maintenance.mode=AUTO_MAINTENANCE`,
`maintenance.enabled=true`, `maintenance.active_checks_enabled=true`,
`maintenance.auto_maintenance_enabled=true` and a `transaction` section.

## Scope
Only `server` and `port` of one explicitly managed `DIRECT-WG` proxy
(`transaction.proxy_name`, direct wireguard) may change. Credentials/keys,
AWG parameters, MTU, DNS, persistent keepalive, dialer-proxy, proxy groups,
rules, listeners, REJECT/fail-closed routing and all other YAML nodes are
preserved. DIRECT-AWG and DIALER-WG remain observation-only.

## Mode gates
- OFF/disabled or `MONITOR_ONLY`: maintenance run rejected; no changes.
- `DRY_RUN`: builds candidate, validates YAML and exact semantic diff, records
  `DRY_RUN_VALIDATED`; file is untouched, no backup dir, no managed Mihomo API call,
  reload or functional probe. Compatibility separation (WEM-M4-02 qualification):
  - **Maintenance DRY_RUN** (`maintenance dry-run`, MVP-3 workflow) permits active
    WARPScout diagnostics/discovery and candidate searching without changing Mihomo.
  - **Transaction DRY_RUN** (`maintenance run`, mode `DRY_RUN`) validates the transaction
    plan/candidate/diff without applying configuration; active Scout diagnostics used by
    the shared maintenance planning/gating logic remain permitted and are not Mihomo
    configuration changes. "No network" above means no Mihomo API/apply calls, not
    disabling permitted Scout active diagnostics.
- `AUTO_MAINTENANCE`: explicit permission above; blocks on UNKNOWN, RECOVERING,
  common failure, cooldown, HEALTHY (no latency replacement), stale/unknown
  generation, ambiguous history, missing/ineligible candidate, active
  `BLOCKED_MANUAL_RECOVERY`; max 1 replacement per cycle and per 24 h per
  instance; Scout PASS is not production PASS (candidate must be TUNNEL_VERIFIED
  with repeated attempts and fresh; post-apply functional probe is separate).

## Transaction sequence (durable journal)
1. Validate permissions/state/fresh evidence (passive metrics/state; API latest
   run AVAILABLE, sufficient fresh samples) and candidate suitability.
2. Exclusive maintenance lock (`<lock_path>.maintenance`); Monitor keeps its own
   lock and is never blocked by long Maintenance operations. Short DB
   transactions only.
3. Inspect managed config fail-closed: absolute regular non-symlink file,
   expected owner/group (default service euid/egid), no group/other write bits,
   bounded size, canonical UTF-8 without BOM, no generated-config marker,
   strict YAML.
4. Strict YAML: PyYAML SafeLoader single document; reject anchors/aliases,
   merge keys, duplicate keys, custom tags, complex keys, unsupported target
   shape/type/styles; reject AWG (`amnezia-wg-option`) and non-empty
   `dialer-proxy`; unique target proxy by `name`.
5. Minimal candidate: replace only `server` and `port` scalar source spans
   (never dump YAML); re-parse and verify semantic diff is non-empty and
   limited exactly to those paths; all other values/types preserved.
6. Journal `PREPARED` (durable) → create backup file in `backup_dir`
   (`0700`, file `0600`, fsync, hash verified) → journal backup ref.
7. Journal `APPLYING` before writing. Permitted adapter re-reads current YAML
   and refuses if hash changed (`CONFIG_CHANGED_EXTERNALLY`), then atomic
   temp+fsync+replace preserving mode/owner; readback verified.
8. Journal `APPLIED` → `VERIFYING`; adapter reloads only via bounded loopback
   `PUT /configs` with the exact managed config path (after version check).
9. HTTP 204/200 is only an acknowledgement (`RELOAD_ACK`), never proof.
   Verify (a) config file hash equals candidate, (b) functional proxy delay
   probe(s) via bounded loopback `GET /proxies/{name}/delay` all succeed.
10. `COMMITTED`: journal outcome, advance generation history (close active
    generation row, insert new active row with boundary cutoff; old history
    rows/observations preserved), set maintenance state `COOLDOWN`.
11. Any apply/verification failure: journal `ROLLING_BACK`, load backup by
    hash, atomic restore, verify original hash. If the initial reload was acknowledged
    (`RELOAD_ACK` event present), request reload of the restored original config as part
    of rollback and journal `ROLLBACK_RELOAD_ACK`; a failed restore or failed rollback
    reload is rollback failure. Success → `ROLLED_BACK`, `rollback_result=OK`, cooldown.
    Failure → `ROLLBACK_FAILED` then `BLOCKED_MANUAL_RECOVERY`: active
    `automation_blocks` row for the instance; all subsequent automatic changes are
    refused until manual intervention.
12. Record result, journal events, generation history and cooldown in SQLite.

## Crash recovery
Journal stages: `PREPARED`, `APPLYING`, `APPLIED`, `VERIFYING`, `ROLLING_BACK`,
terminal `COMMITTED`, `ROLLED_BACK`, `ABORTED`, `ROLLBACK_FAILED`,
`BLOCKED_MANUAL_RECOVERY`, `DRY_RUN_VALIDATED`.
On `maintenance run` (auto) or `maintenance recover`:
- `PREPARED` + original hash → `ABORTED`; unexpected hash → block.
- `APPLYING/APPLIED/VERIFYING/ROLLING_BACK`: original hash → rolled back;
  candidate hash → restore backup; any other hash (external edit) → block.
- If a `RELOAD_ACK` event exists for the interrupted transaction, recovery reloads the
  restored original config via the permitted adapter and journals `RECOVERY_RELOAD_ACK`;
  reload failure becomes rollback failure (`BLOCKED_MANUAL_RECOVERY`).
- Restore failure/missing or corrupt backup → `BLOCKED_MANUAL_RECOVERY` block.
Recovery never overwrites an ambiguous/external configuration state.

## Storage / schema
SQLite schema `PRAGMA user_version=3` (transactional migration v1/v2→v3
preserving MVP-2 history, candidates and generation rows; `candidates.endpoint`
column added; tables `maintenance_transactions`, `transaction_journal_events`,
`automation_blocks`). DB/WAL/SHM `0600`, state dir `0700`, WAL + synchronous
FULL + quick_check + busy_timeout + flock.

## Dependency / deployment contract change
Safe YAML handling uses PyYAML (`yaml.SafeLoader`, host verified 5.4.1 on
Python 3.8.13; Ubuntu 24.04 package `python3-yaml` 6.0.1-2build2 verified via
pure-Python 6.0.1 lab run, 199/199 tests in WEM-M4-04). This is a new external dependency relative to
MVP-3 stdlib-only deployment: `PyYAML>=5.4` must be installed via the distribution
package manager (no global pip/`--break-system-packages`); if it is missing, YAML
operations fail closed with `YAML_DEPENDENCY_MISSING`. See `deployment-contract.md` and
`mvp4-upgrade-guide.md`. WEM keeps
its own tool boundary in `tools/wem/` and does not change Core/CI or
vps-gateway-bootstrap ownership semantics; the managed YAML file must be
explicitly configured by the operator and satisfy the owner contract above.

## Privilege separation (WEM-M4-03, optional but preferred for root 0600 configs)
Production Mihomo YAML is `root:root 0600`; WEM runs as `wem` under
`ProtectSystem=strict` and `NoNewPrivileges=true`. Set `transaction.broker_socket`
(for example `/run/wem/config-broker.sock`) to route all managed-YAML operations
through the root `wem-config-broker.service`:
- the broker owns the single configured `config_path`/`proxy_name` (root-owned
  `/etc/wem/wem-broker.json`, `0600`); requests must match them (`BROKER_TARGET_MISMATCH`);
- every connection is checked with `SO_PEERCRED` against `allowed_uid`;
- operations: `status`/`preview`/`backup`/`apply`/`restore`/`read_sha`; responses contain
  only hashes, sizes, diff paths and old/new endpoint values — never YAML text or secrets;
- `apply` requires an existing durable backup `tx-<tx_id>.yaml.bak` (0600 in 0700 root
  backup dir), re-checks CAS immediately before atomic replace, preserves mode/owner and
  verifies readback SHA; `restore` requires the current SHA to be in
  `allowed_current_sha256` (candidate or original), so external edits are never overwritten;
- WEM never reads/writes the managed config file in broker mode; Mihomo reload (loopback
  `PUT /configs`) and functional delay probe remain in the unprivileged WEM process.
Without `broker_socket`, the file adapter requires the config owned by WEM's euid/egid
(previous laboratory/local model).

### Broker credentials, readiness and atomic write guarantees (WEM-M4-04)
- Canonical broker unit: `Type=notify`, `User=root`, `Group=wem`,
  `SupplementaryGroups=root`, empty `CapabilityBoundingSet`, bounded
  `Restart=on-failure` (`RestartSec=2s`, `RestartPreventExitStatus=2`,
  `StartLimitIntervalSec=60`, `StartLimitBurst=5`), `TimeoutStartSec=15s`.
  `Group=wem` makes the socket gid match without CAP_CHOWN; supplementary `root`
  allows chgrp of root-owned temp/backup files to `root:root` without CAP_CHOWN
  (verified with real kernel checks in a userns with all capabilities cleared).
  `bind()` verifies socket `uid/gid/mode` and removes a failed socket; the broker
  sends `sd_notify(READY=1)` after bind/verification.
- Write/backup ordering is fail-closed: full write (`short write`/`EINTR` handled);
  `fchmod`/`fchown` errors raise `CONFIG_METADATA_FAILED` before replace; fstat
  verifies uid/gid/mode; temp file size+SHA-256 verified; fsync; final CAS
  immediately before atomic replace; strict directory fsync; post-write metadata
  and readback verification; temp cleanup on any pre-replace error. Backup files use
  the same metadata/fsync/readback/cleanup guarantees and become `root:root 0600`
  in a `root:root 0700` directory.
- Errors after `os.replace` are returned as errors (transaction rolls back or blocks;
  never false `NO_CHANGE`). Residual risk: POSIX has no atomic CAS+rename, so a
  concurrent external writer can race between final CAS and replace; operators must
  ensure the managed config has a single writer (WEM broker) and no ad-hoc edits
  during apply.

## Orchestration continuity and cycle budget (WEM-M4-03)
- Active confirmation after a replacement uses the last `COMMITTED` (`new_server:new_port`)
  or `ROLLED_BACK` (`old_server:old_port`) endpoint from the durable journal; the static
  operator `active_endpoint` in config is only the fallback before any transaction.
- `maintenance.cycle_time_budget_s` (30..3000, default 480) caps wall-clock time spent on
  active confirmation, discovery and candidate verification; remaining budget is split
  across attempts/repeats; exhausted budget blocks planning with
  `CYCLE_TIME_BUDGET_EXHAUSTED` and records no fake evidence. Combined with the unit
  `TimeoutStartSec=600s` this prevents a mid-chain systemd kill.
- Rollback/recovery restore passes `allowed_current_sha256=[candidate, original]` to both
  file and broker backends.

## Security/redaction and known limits
Secrets/Bearer tokens and YAML credentials never appear in reports, diff
summaries, journal journal fields/events or exception messages; backups are
protected `0600` files only. Active network operations are confined to
`http_client.py` (`ActiveMaintenanceClient` path allowlist: `PUT /configs`,
`GET /proxies/{name}/delay` with url+timeout, GET version/proxies/proxy).
Laboratory verification only: production VPS/Mihomo were not touched;
`PRODUCTION_QUALIFIED=false`. WEM-M4-03 adds real official Mihomo v1.19.36 loopback
verification (7 scenarios including full orchestration commit/rollback and broker
commit) and WARPScout v0.19.0 sandbox qualification; the full WireGuard tunnel,
DNS/UDP end-to-end traffic and real `-P` in-tunnel ping over a working external WARP
endpoint remain `NOT_TESTED` and require the OWNER EE pilot. WEM-M4-04 adds 10
atomic-write/broker-startup tests (199 total) and isolated synthetic-YAML broker
qualification under real systemd sandbox + capability-free user namespace; production
EE findings remain OWNER-PROVIDED until independent acceptance.
