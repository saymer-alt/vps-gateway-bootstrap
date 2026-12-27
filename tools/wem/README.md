# WEM — WARP Endpoint Manager (MVP-4, transactional endpoint recovery)

Version: `0.4.0-mvp4` (single source `wem/__init__.py`; CLI `wem version` prints `wem 0.4.0-mvp4`).
License: MIT — see `LICENSE`.
Release notes: [RELEASE-NOTES.md](RELEASE-NOTES.md).

**NOT PRODUCTION QUALIFIED.** WEM `0.4.0-mvp4` preserves passive `MONITOR_ONLY` monitoring
(default) and DRY_RUN planning, and adds a laboratory-verified transactional mechanism for
replacing `server`/`port` of one explicitly managed `DIRECT-WG` proxy with durable journal,
backup, post-check and automatic rollback. `AUTO_MAINTENANCE` requires explicit config
permission and is disabled by default; production use requires separate OWNER GO and pilot
qualification. See [docs/mvp4-transaction-contract.md](docs/mvp4-transaction-contract.md)
and [docs/mvp4-test-matrix.md](docs/mvp4-test-matrix.md).

## Scope

MVP-1 mock diagnostics are preserved unchanged in behavior:
- strict JSON schema v1 config validation;
- mock Mihomo fixture adapter;
- synthetic WARP Scout v0.19.0 schema v1/NDJSON adapter (no Scout execution);
- formal health states and G1–G5 mass guard;
- human/JSON reports; exit codes 0/1/2/3/4.

MVP-2 adds passive live monitoring and SQLite history under an explicit schema v2:
- Python stdlib `http.client` passive Mihomo client: loopback-only, no redirects, no
  environment HTTP proxy, bounded connect/read/total timeouts, bounded response size,
  strict JSON parsing, Bearer secret from a file reference or explicit `none`;
- allowed requests only: `GET /version`, `GET /proxies`, optional targeted
  `GET /proxies/{name}` fallback (no query); normal cycle = two requests;
- SQLite storage (stdlib, WAL, schema version via `PRAGMA user_version`, dedup key,
  conflict events, API failures, gaps, selection changes, bounded retention default 30 days);
- history semantics: delay 0 = failed check (not packet loss), bounded 10-entry FIFO,
  RFC3339 nanosecond timestamps normalized to UTC ns, `main` and `extra[url]` series stored
  separately, no raw URL/query strings stored;
- metrics: total/success/failed, success rate, mean/median successful delay, trailing
  streaks, last success/failure, freshness, coverage, gaps, insufficient evidence,
  selected exit and reserve state; windows 15m/1h/24h/7d (default 1h/24h);
- endpoint generation tracking via explicit operator-controlled token; missing token =
  `GENERATION_UNKNOWN`; ambiguous reuse = `AMBIGUOUS_HISTORY`; conservative boundary cutoff;
- CLI commands `monitor once`, `status --live`, `history --live`; live mode requires both
  schema v2 `mihomo.mode="passive"` and explicit `--live`; no automatic mock-to-live switch;
- local tests: 199 tests total (83 MVP-1 + MVP-2/MVP-3/MVP-4/M4-03/M4-04
  synthetic/loopback tests) PASS on Python 3.8.13; external dependency: `PyYAML>=5.4`
  for managed YAML (documented deployment contract change; missing PyYAML fails closed
  as `YAML_DEPENDENCY_MISSING`).

MVP-4 adds a bounded transactional endpoint replacement path (`0.4.0-mvp4`):
- strict YAML inspection/patch using `yaml.SafeLoader` in `wem/yaml_config.py`
  (single document; rejects anchors/aliases, merge keys, duplicate keys, custom tags,
  unsupported styles/shapes, generated config, symlink/owner/permission violations; only
  `server`/`port` source spans are replaced with exact semantic diff verification);
- durable SQLite schema version 3 transaction journal (`maintenance_transactions`,
  `transaction_journal_events`, `automation_blocks`; transactional migration from v1/v2
  preserving history; `candidates.endpoint` column) plus generation boundary advance and
  cooldown; backup files `0600` in `0700` backup directory;
- permitted adapter (`wem/apply_adapter.py`): atomic fsync+replace config write with
  external-change gate, bounded loopback `PUT /configs` reload and functional
  `GET /proxies/{name}/delay` probe in `http_client.py` (HTTP 204 is only an
  acknowledgement, never proof of application; rollback also reloads the restored original
  config when the initial reload was acknowledged, and recovery reloads it when a
  `RELOAD_ACK` event exists — reload failure => `BLOCKED_MANUAL_RECOVERY`);
- fail-closed crash recovery (`maintenance recover` / automatic on `maintenance run`);
  failed rollback marks `BLOCKED_MANUAL_RECOVERY` and blocks subsequent automatic changes;
- mode gates: `MONITOR_ONLY` default, `DRY_RUN` no configuration changes or Mihomo
  API/apply calls (active Scout diagnostics remain permitted for maintenance planning),
  `AUTO_MAINTENANCE` requires explicit permission, max one replacement per cycle and per
  24 h, HEALTHY not replaced for latency, UNKNOWN/RECOVERING/common failure/cooldown block;
  DIRECT-AWG and DIALER-WG remain observation-only.
- MVP-4 integration qualification (`WEM-M4-02`): bounded per-test runner
  (`scripts/run_bounded_tests.py`), Python 3.8/PyYAML 5.4.1 and pure PyYAML 6.0.1
  177/177 tests, official Mihomo v1.19.36 loopback lab (candidate validation, `PUT /configs`,
  readback/endpoint-only diff, functional handshake verification, rollback, interrupted
  recovery, external modification, routes unchanged). See `docs/deployment-contract.md`,
  `docs/mvp4-upgrade-guide.md`, `docs/mvp4-test-matrix.md`; production qualification
  remains absent.
- Production qualification preparation (`WEM-M4-03`): optional privilege-separated
  `wem/config_broker.py` root service (`wem-config-broker.service`, `libexec/wem-config-broker.py`)
  that performs all managed-YAML reads, CAS endpoint-only patch, root-only 0600 backups
  and atomic restore over a peer-verified AF_UNIX socket; WEM stays unprivileged and
  never receives configuration text/secrets. Transaction config adds optional
  `broker_socket`; maintenance adds `cycle_time_budget_s` bounding active Scout work
  within the unit timeout; post-commit active confirmation uses the last committed or
  rolled-back endpoint from the durable journal; the maintenance unit runs the
  transactional entrypoint (`maintenance run`) with `PYTHONPATH=/opt/wem`. WARPScout
  v0.19.0 qualification found it works with empty capabilities, no TUN/raw sockets,
  `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`, 0640 account reads and bounded
  process-group cleanup, but crashes (SIGSEGV) under `MemoryDenyWriteExecute=yes`, so
  that hardening flag is intentionally absent from `wem-maintenance.service`. Full
  orchestration (detection → confirmation → discovery → qualification → plan → apply →
  verify → commit/rollback) is covered by 189 tests and 7 real Mihomo v1.19.36 loopback
  lab scenarios. See `docs/qualification-pilot-m4-03.md`; `PRODUCTION_QUALIFIED=false`.
- Production findings and atomic write hardening (`WEM-M4-04`): canonical
  `wem-config-broker.service` now uses `Type=notify`, `Group=wem`,
  `SupplementaryGroups=root`, empty `CapabilityBoundingSet`, bounded
  `Restart=on-failure` (`RestartSec=2s`, `RestartPreventExitStatus=2`,
  `StartLimitBurst=5` / `StartLimitIntervalSec=60`), `TimeoutStartSec=15s`, and
  socket ownership/mode verification + `sd_notify(READY=1)` before serving. This
  removes the EE VPS `PermissionError`/restart loop on `os.chown(socket, 0, wem_gid)`
  without CAP_CHOWN: primary group wem creates the socket with the right gid, and
  supplementary group root lets the root-owned temp/backup files be chgrp'd back to
  `root:root 0600` (verified with a real-kernel user-namespace test, `CapEff=CapBnd=0`).
  `_atomic_write`/backup paths are fail-closed: full writes with short-write/EINTR
  handling, fchmod/fchown errors block replace, fstat metadata verification
  (`uid/gid/mode`), temp size+SHA-256 verification, fsync before final CAS, atomic
  replace, directory fsync, post-write metadata/readback verification and temp cleanup;
  errors after replace are reported (rollback, never false NO_CHANGE). Added 10
  regression tests (total 199) and an isolated synthetic-YAML broker qualification under
  real systemd user-manager sandbox + capability-free user namespace. See
  `docs/qualification-pilot-m4-04.md`; `PRODUCTION_QUALIFIED=false`.
- Final qualification and integration readiness (`WEM-M4-05`): the broker unit no
  longer uses systemd `StateDirectory=` for the backup tree. Proven production
  finding: systemd recursively reset ownership of `StateDirectory` contents to
  `User=/Group=`, changing `root:root` backups to `root:wem` and causing
  `CONFIG_EXTERNAL_OWNER`; the unit now uses `ReadWritePaths=/etc/mihomo
  /var/lib/wem-broker` with `/var/lib/wem-broker` pre-created `root:root 0700`,
  and the broker creates/verifies backups `root:root 0700`/`0600`. `load_backup`
  rejects wrong owner/group/mode (`ROLLBACK_BACKUP_METADATA`). Independent
  Python 3.12/3.13 regression, full lab auto-repair qualification, main integration
  candidate and deployment/upgrade/rollback guidance are in this release package;
  `PRODUCTION_QUALIFIED=false`, `AUTO_MAINTENANCE` disabled.

## Limitations and generation caveat

- The passive Mihomo API does not expose endpoint identity (`server`/`port`). A generation
  token is an **operator assertion**, not an independently confirmed endpoint fingerprint.
  WEM cannot detect an endpoint change if the operator updates an endpoint without updating
  the token. It never claims automatic endpoint-change detection.
- No real Mihomo runtime qualification was run in M2-02 or MVP-4; tests use synthetic
  loopback HTTP servers and temporary files/DBs. No production access, no real Scout,
  no WARP registration, no systemd installation and no production reload/apply exist in
  this release; `PRODUCTION_QUALIFIED=false`.
- DIRECT-AWG and DIALER-WG remain profile definitions with passive monitoring only;
  separate production qualification is required. AWG options are not assumed exposed by API.
- Future router portability (`FUTURE_ROUTER_PORTABILITY`: Keenetic/Netcraze/Entware/KAS) is
  a deferred architectural direction only; no router code/deployment exists.
- Details: `docs/mvp2-contracts.md`, `docs/architecture-amendments.md`,
  `docs/fleet-compatibility.md`, `docs/regression-backlog.md`, `docs/roadmap.md`.

## Requirements and quickstart

Python 3.8+ (verified 3.8.13). MVP-4 managed YAML requires `PyYAML>=5.4` (verified 5.4.1
on the laboratory host); this is an explicit deployment contract change documented in
`docs/linux-install.md`. No installation of WEM itself is required:

```bash
PYTHONPATH=tools/wem python3 -m wem --help
PYTHONPATH=tools/wem python3 -m wem version
PYTHONPATH=tools/wem python3 -m wem config validate --config tools/wem/examples/healthy_config.json --json
PYTHONPATH=tools/wem python3 -m wem config validate --config tools/wem/examples/wem_config_v2.json --json
# Existing MVP-1 mock status (unchanged):
PYTHONPATH=tools/wem python3 -m wem status --config tools/wem/examples/healthy_config.json --mihomo-fixture tools/wem/examples/healthy_mihomo_fixture.json --json
# Live passive mode requires schema v2 config + explicit --live (operator/deployment stage):
PYTHONPATH=tools/wem python3 -m wem monitor once --config /etc/wem/wem.json --live --json
PYTHONPATH=tools/wem python3 -m wem status --config /etc/wem/wem.json --live
PYTHONPATH=tools/wem python3 -m wem history --config /etc/wem/wem.json --live --window 24h
# Offline/test mock monitor mode (explicit; no sockets; synthetic fixture only):
PYTHONPATH=tools/wem python3 -m wem monitor once --config /etc/wem/wem-mock.json --mock-fixture fixture.json --db /tmp/wem.sqlite3
```

Synthetic schema v2 example: `examples/wem_config_v2.json`. Schema v1 examples remain valid
for mock commands. Config validation never reads secret file contents.

## CLI exit codes (`monitor once`)

- `0` success (or `SKIPPED_OVERLAP`); `3` run stored but degradation/suspect/unknown detected
  (observations stored; this is a normal diagnostic completion, not Monitor failure);
- `4` API failure (unavailable/auth/version/malformed/oversized/timeout/redirect; exit 4,
  no fabricated observations); `5` storage failure; `2` invalid config/usage/mode;
  `1` unexpected internal error (sanitized).
- `status --live` reads SQLite only and returns 0/3/2/5/1; `history --live` returns 0/2/5/1.

For systemd later (not installed/implemented here): exit `0` and `3` are normal completion
(diagnostic findings are captured in SQLite/report); `4`/`5`/`2` indicate API/storage/config
failures; journald receives the exit status. systemd units are deployment-time operator work.

## Input formats

- Configuration v1 (mock): `schema_version`, `mihomo` (`mode:"mock"`), `scout`, `allowlist`,
  `health_policy`, `mass_guard`; strict unknown/duplicate/NaN/credentials/plaintext checks.
- Configuration v2 (monitor): adds `instance_id`, `monitor`, `storage`; `mihomo.mode` is
  `mock` or `passive`; loopback `api_base`; `secret_ref` `{"type":"file","path":...}` or
  `{"type":"none"}`; allowlist entries require explicit `profile` (`DIRECT-WG`, `DIRECT-AWG`,
  `DIALER-WG`) and optional `generation` token `[A-Za-z0-9._-]{1,64}`.
- Mock Mihomo fixture: strict JSON schema version 1 envelopes (same as MVP-1) for mock status;
  monitor mock mode consumes the same fixture envelopes through `MockMihomo` (no sockets).
- Scout input: synthetic v0.19.0 JSON/NDJSON (unchanged; never invoked by Monitor).

## Security summary

Run WEM as an unprivileged service user (`wem`) with `/opt/wem` read-only, `/etc/wem`
config/secret `root:wem 0640`, `/var/lib/wem` state `0700`, DB/lock `0600`; loopback-only
Mihomo API; never put secrets in CLI arguments, logs, DB, reports or exceptions. A Mihomo
Bearer secret is not made read-only by WEM's method restrictions; it grants broader API
rights and must be protected by loopback binding, file permissions, service isolation and
systemd hardening (`docs/mvp2-contracts.md`). Ordinary monitoring does not require root.

## Standalone release, installation and EE pilot

The standalone release archive `wem-0.2.0-mvp2.tar.gz` contains the Python package, docs,
synthetic configs (including `examples/wem_config_v2_ee_3proxies.json`), systemd unit
templates in `systemd/`, installation guide, EE pilot guide and uninstall/rollback guide;
it excludes tests, Git metadata and operational data and requires no Git/pip/Docker.

- Installation layout and manual smoke: `docs/linux-install.md`
- EE VPS pilot commands, checkpoints, stop criteria and rollback: `docs/ee-pilot-guide.md`
- Uninstall/rollback preserving history by default: `docs/uninstall-rollback.md`
- Systemd templates (stored in repository `tools/wem/systemd/`, not installed by WEM):
  `systemd/wem-monitor.service`, `systemd/wem-monitor.timer` (oneshot, User=wem,
  StateDirectory=wem 0700, UMask=0077, loopback-only IPAllow, SuccessExitStatus=0 3,
  Restart=no, bounded TimeoutStartSec=25s; timer 45s boot / 30s interval, Persistent=false).
  Systemd runtime validation is `STATIC_ONLY` in M2-03; OWNER installs/enables only after
  manual smoke and separate GO.

Release packaging is verified by two deterministic builds and fresh extraction; see M2-03
acceptance artifacts (`RELEASE-MANIFEST.md`).

## Tests

```bash
cd tools/wem && python3 -m unittest discover -s tests
```

MVP-2 keeps all 83 MVP-1 tests and adds M2-T01…M2-T34 + coordinator findings C01–C05
coverage using a synthetic loopback server at `127.0.0.1:0` and temporary SQLite files.
No production API/Scout/WARP calls are made by tests. MVP-4 adds 23 synthetic/loopback
tests (YAML safety, transaction success/failure/rollback/crash matrix, concurrency,
four-instance isolation, migration, secret redaction); WEM-M4-03 adds 12 tests
(privileged config broker protocol/CAS/restore/peer uid, broker commit/rollback/recovery,
full-chain orchestration commit/rollback from passive DEGRADED, post-commit effective
endpoint + daily limit, observation-only AWG/DIALER profiles, cycle time budget, config
v4 validation, systemd/broker packaging); WEM-M4-04 adds 10 tests (broker socket
ownership/readiness/sd_notify, fail-closed fchmod/fchown/fstat metadata, short/zero/EINTR
writes, final CAS race, backup metadata/fsync cleanup, post-replace dir-fsync error and
transaction rollback); total 199 tests. This release is
NOT production qualified; production pilot requires separate OWNER GO and acceptance.
