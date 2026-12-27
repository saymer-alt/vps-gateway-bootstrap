# WEM Release Notes

## WEM 0.4.0-mvp4 — Transactional Endpoint Recovery (laboratory verified)

Version: `0.4.0-mvp4` (`wem version` prints `wem 0.4.0-mvp4`).
Status: **NOT PRODUCTION QUALIFIED.** `MONITOR_ONLY` remains default; `DRY_RUN` never
modifies configuration; `AUTO_MAINTENANCE` requires explicit `auto_maintenance_enabled=true`
and a `transaction` section.

### Implemented
- `wem/yaml_config.py`: strict `yaml.SafeLoader` YAML inspection and minimal scalar-span
  patch; rejects anchors/aliases, merge keys, duplicate keys, custom tags, multi-document,
  unsupported target shape/stylesheet, generated config; permits only `server`/`port` of one
  direct WireGuard proxy (no AWG/dialer); verifies exact semantic diff preserving all other
  keys/invariants.
- `wem/apply_adapter.py`: fail-closed file adapter (symlink/owner/permission/generated/YAML
  checks), atomic fsync+replace writes and restore, `0600` backups in `0700` dir, external
  change gate; `ManagedConfigAdapter` reloads via bounded loopback `PUT /configs` and
  functional `GET /proxies/{name}/delay` verification (HTTP 204 ack is not proof).
- `wem/transaction.py`: durable SQLite transactional journal, crash recovery, generation
  boundary advance, cooldown, daily/cycle limits, common-failure/UNKNOWN/RECOVERING/HEALTHY
  gates, `BLOCKED_MANUAL_RECOVERY` automation block on failed rollback; CLI
  `maintenance run` / `maintenance recover`.
- SQLite schema v3 migration (v1/v2→v3 transactional, preserves history); candidates
  endpoint column; transaction journal/events/automation blocks tables.
- `http_client.py` adds `ActiveMaintenanceClient` with strict path/method allowlist
  confined to the single network module; `PassiveClient` remains GET-only.
- Dependencies: **PyYAML>=5.4** (verified 5.4.1 on Python 3.8.13) added for safe YAML;
  deployment contract change documented in README/linux-install/mvp4-transaction-contract;
  missing PyYAML fails closed.
- Tests: 177 PASS on Python 3.8.13 (all 154 prior regression tests preserved + 23 MVP-4
  synthetic/loopback tests covering YAML safety, success/failure/rollback, HTTP 204,
  timeout, external edit, crash matrix, recovery, migration, concurrency, four-instance
  isolation, secret redaction).

### Production qualification preparation (WEM-M4-03)
- `wem/config_broker.py` + `libexec/wem-config-broker.py` + `systemd/wem-config-broker.service`:
  privilege-separated root broker for one managed Mihomo YAML (peer-verified AF_UNIX,
  SO_PEERCRED allowed_uid, fixed config/proxy path, CAS hashes, strict YAML endpoint-only
  preview/apply, root-only 0600 backups, restore with allowed-current-hash gate; responses
  return only hashes/diff metadata, never config contents). WEM transaction config adds
  optional `transaction.broker_socket`; `BrokerConfigAdapter` uses it while reload and
  functional verification stay in the unprivileged WEM process.
- `maintenance.cycle_time_budget_s` (30..3000, default 480) bounds Scout discovery,
  confirmation and candidate verification within `TimeoutStartSec=600s`.
- Orchestration continuity: active confirmation after a committed/rolled-back replacement
  uses the effective endpoint from the durable transaction journal instead of the stale
  operator `active_endpoint`; rollback restore re-checks the allowed current hash (external
  edits are never overwritten).
- `systemd/wem-maintenance.service`: runs `maintenance run` with `WorkingDirectory=/opt/wem`,
  `PYTHONPATH=/opt/wem`, no `MemoryDenyWriteExecute` (WARPScout v0.19.0 SIGSEGV finding),
  `TimeoutStopSec=15s`.
- WARPScout v0.19.0 sandbox qualification: works unprivileged with empty capabilities,
  no TUN/raw sockets, AF_UNIX/AF_INET/AF_INET6 only, read-only system, hidden home, 0640
  account file and bounded process-group cleanup; account unreadable fails closed without
  secret leakage. `MemoryDenyWriteExecute=yes` crashes it with SIGSEGV (reproduced via
  systemd user manager). Real `-P` in-tunnel ping over a working external WARP endpoint
  remains for OWNER EE pilot.
- Tests: 189 PASS on Python 3.8.13 (177 prior preserved + 12 M4-03 tests: broker protocol
  and CAS/restore/peer enforcement, broker AUTO/rollback/recovery, full chain commit and
  rollback from passive DEGRADED, post-commit effective endpoint + daily limit,
  observation-only AWG/DIALER, cycle budget, config validation, packaging). Real Mihomo
  v1.19.36 loopback lab: 7 scenarios PASS (4 prior + full chain commit, full chain
  rollback, broker full chain commit), routes unchanged.
- Docs: `docs/qualification-pilot-m4-03.md`, updated deployment/transaction contracts,
  upgrade guide and EE pilot guide; synthetic examples `wem_config_v4_synthetic_dry_run.json`
  and `wem_broker_v1_synthetic.json`.

### Production findings and atomic write hardening (WEM-M4-04)
- F01 canonical `wem-config-broker.service`: `Type=notify`, `Group=wem`,
  `SupplementaryGroups=root`, empty `CapabilityBoundingSet`, bounded
  `Restart=on-failure` (`RestartSec=2s`, `RestartPreventExitStatus=2`,
  `StartLimitBurst=5`/`StartLimitIntervalSec=60`), `TimeoutStartSec=15s`; broker `bind()`
  verifies socket mode/uid/group and removes a failed socket; `sd_notify(READY=1)` after
  bind. Fixes EE `PermissionError` on `os.chown(socket, 0, wem_gid)` without CAP_CHOWN:
  primary group wem creates the socket with the right gid; supplementary root allows
  chgrp of root-owned files to `root:root 0600` (verified with real kernel semantics in
  an unprivileged user namespace with `CapEff=CapBnd=0`, `NoNewPrivs=1`).
- F02-F04 `wem/apply_adapter.py`: fail-closed metadata (fchmod/fchown errors raise
  `CONFIG_METADATA_FAILED` before replace; fstat verification `uid/gid/mode`), full writes
  (`_write_all` handles short writes and `EINTR`; zero/failed write raises
  `CONFIG_WRITE_FAILED`), temp size+SHA-256 verification before replace, fsync before
  final CAS, final CAS immediately before `os.replace`, strict directory fsync,
  post-write metadata/readback verification, temp cleanup on any pre-replace error;
  backup creation now also full-write + fchmod/fchown/fstat/fsync/readback and cleans up
  partial files (`BACKUP_METADATA_FAILED`, `BACKUP_FSYNC_FAILED`). Post-replace errors are
  raised so the transaction rolls back (or blocks on repeated failure) and never reports
  false NO_CHANGE. Residual CAS/replace race documented (no atomic rename-CAS in Linux;
  single-writer + no concurrent external writers required).
- Tests: 199 PASS on Python 3.8.13 (189 prior preserved + 10 M4-04 tests). Isolated
  operational qualification (`lab/broker_sandbox_qualification.py`): synthetic YAML only,
  real systemd user-manager sandbox (`NoNewPrivileges`, `MemoryDenyWriteExecute`,
  `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`, `ProtectSystem=strict`,
  `ProtectHome`, `PrivateTmp`, `ReadWritePaths`) and capability-free user namespace
  (root-like uid/gid mapping): backup/apply/restore, `root:root 0600` preservation, CAS
  mismatch, short write, fchmod/fchown/fsync failures, cleanup, no extra changes,
  broker restart/recovery — all checks PASS.
- Docs: `docs/qualification-pilot-m4-04.md`, updated deployment/transaction contracts,
  upgrade guide, test matrix and EE pilot guide.

### Integration qualification (WEM-M4-02)
- Real official Mihomo v1.19.36 (GitHub release asset SHA-256 verified, commit
  `d3dadabf36a8bc9b957f3b023e2b41d47cc17cd0`) tested in an isolated loopback laboratory:
  candidate config test, real `PUT /configs` (204), functional verification by observing
  WireGuard handshake UDP destination, rollback, interrupted recovery, external config
  modification, route tables unchanged.
- Rollback now requests reload of restored original config when the initial reload was
  acknowledged (failure => `BLOCKED_MANUAL_RECOVERY`); recovery reloads when `RELOAD_ACK`
  exists; `ROLLBACK_RELOAD_ACK`/`RECOVERY_RELOAD_ACK` journal events added. YAML semantic
  `diff_paths` now lists only actually changed fields.
- Reproducible deployment contract and upgrade guide (`docs/deployment-contract.md`,
  `docs/mvp4-upgrade-guide.md`); PyYAML Ubuntu 24.04 package 6.0.1 compatibility tested
  with extracted pure-Python sources (no global pip); bounded per-test runner
  `scripts/run_bounded_tests.py` (177/177, 0 timeouts/orphans); test script interpreter
  and HTTP server teardown hardened. Backlog adds `POSSIBLE_UPSTREAM_NETWORK_INCIDENT`.
- Detailed limitations: synthetic/loopback/temp DB only; real Mihomo lab does not
  establish full WireGuard tunnel connectivity; Python 3.12 runtime NOT_TESTED; production
  VPS/Mihomo not touched; `PRODUCTION_QUALIFIED=false`; no production qualification.
- `DIRECT-AWG`/`DIALER-WG` remain observation-only; no physical VPS rollout.

## WEM 0.2.0-mvp2 — Passive Mihomo Monitor & History

Release version: `0.2.0-mvp2` (single source `wem/__init__.py`; `wem version` prints `wem 0.2.0-mvp2`).
Status: **MONITOR_ONLY implementation, synthetic/loopback verified — NOT PRODUCTION QUALIFIED.**

### Implemented
- Passive HTTP transport (`wem/http_client.py`): Python stdlib `http.client`, loopback-only
  destination (127.0.0.1/::1/localhost), no redirects, no environment HTTP proxy, bounded
  connect/read/total timeout, bounded response size, strict JSON (duplicate keys/NaN
  rejected), error mapping 401/403/404/429/500/503/504/3xx/timeout/connection refused,
  Bearer secret or explicit none, no secret in logs/DB/CLI/exceptions.
- Allowed API calls only: `GET /version`, `GET /proxies`, optional fallback
  `GET /proxies/{name}` (URL-escaped, no query); normal cycle makes exactly two GETs.
  No active delay endpoints, no group/delay, no PUT/PATCH/DELETE, no reload/selection/Scout.
- History parser and metrics (`wem/history.py`): strict RFC3339 nanosecond timestamps
  normalized to UTC ns; `delay=0` = failed health check (not packet loss); bounded 10-entry
  history understood; oldest→newest sorted; duplicate idempotence; conflict events;
  `main` vs `extra[url]` series stored separately; raw URL/query strings never stored;
  total/success/fail, success rate, mean/median successful delay, trailing streaks,
  last success/failure, freshness, actual coverage, gaps, insufficient evidence; windows
  15m/1h/24h/7d (default 1h/24h).
- Coordinator contract fixes C01–C05:
  - C01 state precedence: API unavailable / unknown generation / ambiguous /
    insufficient / stale → `UNKNOWN`; thresholds applied only with sufficient data;
    passive monitor never emits `FAILED`.
  - C02 generation limitations: explicit operator token only; missing →
    `GENERATION_UNKNOWN`; reused/ambiguous token → `AMBIGUOUS_HISTORY`; conservative
    boundary cutoff persisted and old history never transferred to a new generation;
    no claim of automatic endpoint-change detection; no production YAML reading.
  - C03 series separation and no raw URL storage.
  - C04 bounded retention across all operational tables (default 30 days), DB/WAL
    permissions 0600/state dir 0700, no VACUUM per 30 s, transactional safe failure.
  - C05 configurable intervals/retention and no hardcoded VPS paths in core logic;
    `FUTURE_ROUTER_PORTABILITY` (Keenetic/Netcraze/Entware/KAS) documented as deferred
    research only.
- SQLite storage (`wem/storage.py`): schema version via `PRAGMA user_version=1`, WAL,
  foreign keys, busy_timeout, quick_check, dedup UNIQUE key, observation conflicts,
  monitor runs/outcomes, API failures, gaps, selected exit changes, group state,
  retention pruning, non-blocking flock lock, multi-instance isolation, symlink refusal.
- Monitor orchestration (`wem/monitor.py`): one passive cycle; selected exit (`now`/`fixed`)
  and reserve state from groups; selected-exit change events; simultaneous degradation
  summary; `automatic_changes_allowed=false`; `SKIPPED_OVERLAP` safe exit 0.
- CLI 0.2.0-mvp2: preserves MVP-1 `version`, `config validate`, mock `status` and exit codes;
  adds `monitor once --live`, `monitor once --mock-fixture`, `status --live`,
  `history --live`; schema v2 config validation; live requires both passive mode and
  explicit `--live`; exit codes 0/2/3/4/5/1 documented; human/JSON reports.
- Documentation: `README.md`, `docs/mvp2-contracts.md`, updated amendments/roadmap/
  regression backlog/fleet compatibility, synthetic `examples/wem_config_v2.json`,
  `examples/wem_config_v2_ee_3proxies.json`, installation/EE pilot/uninstall guides.
- Packaging/systemd templates: `systemd/wem-monitor.service`, `systemd/wem-monitor.timer`
  (templates only; not installed by WEM; static verification only in M2-03); standalone
  `wem-0.2.0-mvp2.tar.gz` release archive with deterministic build verification.
- Tests: 125 PASS on Python 3.8.13 (83 existing MVP-1 tests preserved + 42 new MVP-2 tests
  covering M2-T01…M2-T34 and C01–C05 with synthetic loopback HTTP server); M2-03 adds
  packaging/systemd regression tests (see M2-03 acceptance artifacts).

### Limitations
- NOT PRODUCTION QUALIFIED; no real Mihomo runtime/pilot qualification performed.
- No systemd unit installation, no deployment, no production access, no real Scout/WARP.
- No automatic endpoint replacement, reload, config write, maintenance or rollback; no GUI/
  web/daemon/central server; no UDP/DNS active qualification; no external dependencies.
- Endpoint generation is an operator assertion only; API does not expose server/port.
- DIRECT-AWG and DIALER-WG remain passive-observation profiles requiring separate
  production qualification.
- Router portability remains deferred research (`FUTURE_ROUTER_PORTABILITY`), not implemented.

## WEM 0.1.0-mvp1 Release Notes

Release: `wem-0.1.0-mvp1.tar.gz`
Version: `0.1.0-mvp1` (single source: `wem/__init__.py`; CLI `wem version` prints `wem 0.1.0-mvp1`).
License: MIT (see `LICENSE`).
Status: **MVP-1 mock-only diagnostics — NOT PRODUCTION READY.**

### Implemented in this release
- Strict JSON configuration validation (schema version 1, unknown fields/duplicates/NaN rejected, mock-only mode).
- Mock Mihomo API adapter (`/version`, `/proxies`, `/proxies/{name}`, mock delay) from synthetic fixture JSON; no sockets/HTTP.
- Synthetic WARP Scout v0.19.0 JSON schema v1 adapter for JSON and NDJSON stream inputs; no Scout execution.
- Allowlist inventory and endpoint/path/transport resolution.
- Health classification: `HEALTHY`, `SUSPECT`, `DEGRADED`, `FAILED`, `UNKNOWN` with `evidence_state`/final `state` distinction.
- Diagnostic mass-degradation guard G1–G5 (report-only); `automatic_changes_allowed=false` always.
- Human-readable and `--json` reports; deterministic exit codes 0/1/2/3/4.
- 83 synthetic tests (64 original WEM-03A + 19 WEM-04A regressions) PASS on Python 3.8.13.
- WEM-04A fixes included: large-integer validation; per-proxy delay 404 handling; exact proxy type matching; nanosecond timestamps; `measured=true` null-loss rejection; strict fixture body parsing; `FRESHNESS_UNKNOWN`; `SAMPLE_SIZE_UNKNOWN`; DIRECT-AWG qualification guard; snapshot name validation; semver-like Scout version validation.

### Limitations (not implemented; not claimed)
- No real Mihomo API adapter; no network/HTTP/socket calls.
- No Mihomo history analytics, history storage, retention, dedup or endpoint generation tracking.
- No Monitor or Maintenance components, timers, daemon, locking or automatic operation.
- No real Scout scans, process execution or WARP registration.
- No UDP/DNS functional qualification; no real account/production qualification.
- No endpoint modification/replacement, configuration write, reload, transaction or rollback engine.
- DIRECT-AWG and DIALER-WG are not production-qualified; DIRECT-AWG remains conservative `UNKNOWN` / observation-only until separate qualification. Presence of `amnezia-wg-option` in API is not assumed guaranteed; MVP-2 should research explicit profile definition via WEM configuration.
- No systemd/cron/pip packages/Docker/installer; no production deployment.
- Production deployment is prohibited with this release.

### Preserved architecture amendments (not implemented here)
- Amendment #1: Mihomo + functional checks are the primary operational diagnostics; WARP Scout is candidate discovery/pre-qualification only (`Scout PASS != production PASS`); Monitor/Maintenance and history deduplication/endpoint generation tracking remain future work.
- Amendment #2: DIRECT-WG (EE first pilot), DIRECT-AWG (Moscow, separate qualification), DIALER-WG (Moscow, separate qualification); `MONITOR_ONLY`, `DRY_RUN`, `AUTO_MAINTENANCE` are future modes, not MVP-1 CLI commands.
- Four autonomous WEM instances (one codebase/version, per-instance config/allowlist/history/account refs/intervals), no central server; EE first pilot, Moscow AWG/DIALER-WG separate qualification; fail-closed preserved; mass automatic replacements prohibited.
- Details: `docs/architecture-amendments.md`, `docs/fleet-compatibility.md`, `docs/regression-backlog.md`, `docs/roadmap.md`.

### Release archive contents
`wem/` package, `README.md`, `RELEASE-NOTES.md`, `LICENSE`, synthetic `examples/` (config, healthy Mihomo fixture, Scout fixture, degraded/UNKNOWN fixture), and `docs/` architecture records. Tests and full repository checkout are not required to run the release and are excluded from the release archive; the full source snapshot with tests is in the WEM-05A acceptance artifacts.
