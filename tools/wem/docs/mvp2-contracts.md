# WEM MVP-2 Accepted Contracts (compact record)

Status: implemented in `0.2.0-mvp2` and verified by synthetic/loopback tests.
**NOT PRODUCTION QUALIFIED.** No production Mihomo API calls, Scout, WARP registration,
systemd installation, reload or endpoint replacement exist or are authorized here.
Source: accepted WEM-M2-01 contracts (REPORT, API/HISTORY/STORAGE/SCHEDULING/SECURITY/
CLI/IMPLEMENTATION/TEST-MATRIX/PILOT) plus coordinator corrections C01–C05 applied in M2-02.

## Target and mode
`MONITOR_ONLY`: passive Mihomo API, SQLite history, metrics, degradation detection,
selected exit/reserve observation, human/JSON reports. Target upstream Mihomo `v1.19.36`
(commit `d3dadabf36a8bc9b957f3b023e2b41d47cc17cd0`) from static source analysis; runtime
qualification still required. Automatic changes are disabled everywhere.

## Passive API surface
- Allowed: `GET /version`, `GET /proxies`, optional targeted `GET /proxies/{name}`
  (URL-escaped, no query); normal cycle = two loopback GETs.
- Forbidden: `/proxies/{name}/delay`, group delay, DNS flush/query, `PUT/PATCH/POST/DELETE`,
  selection, reload, config modification, Scout. GET is not assumed safe by method alone.
- Source-confirmed: history depth 10 (FIFO oldest→newest); entry `{time, delay}` with
  RFC3339 nanosecond local-timezone timestamps; `delay=0` = failed check, not packet loss;
  `alive` starts true and is not proof; top-level `history` vs `extra[url]` differ on
  unsatisfied expected status; API does not expose `server`, `port`, `amnezia-wg-option`;
  groups expose `now`, `all`, `fixed`, `testUrl`; cachefile stores only selected groups;
  restart/reload clears in-memory history.
- Transport: stdlib `http.client`, loopback-only `http://127.0.0.1|::1|localhost:<port>`,
  no redirects, no env HTTP proxy, bounded connect/read/total timeout (api_timeout_ms
  100–10000, default 2000), response limit default 1 MiB (64 KiB–8 MiB), strict JSON,
  Bearer file secret (regular file, no symlink, no world bits, max 4096 bytes) or explicit
  `none`; no secret in CLI/logs/DB/reports/exceptions. API failure → `UNKNOWN`, never
  fabricated failed observations or endpoint blame.

## History and metrics
- `main` and `extra[url]` series stored separately; no mixed success rate; explicit source
  labels (`mihomo_history.main` / `mihomo_history.extra`); raw URLs/queries never stored
  (only SHA-256 `test_url_digest`).
- Dedup identity key: source + instance_id + proxy_name + generation identity +
  observed_at_ns + series + test_url_digest. Same key/same delay = duplicate ignored;
  same key/different delay = diagnostic conflict event, original preserved.
- Metrics computed on read from raw observations: total/successful/failed, success rate,
  mean/median successful delay, trailing success/failure streak, last success/failure,
  freshness, actual coverage, gaps, insufficient evidence. Windows 15m/1h/24h/7d; default
  short 1h / primary 24h. No mixing with Scout measurements or tunnel packet loss.
- C01 precedence: any API unavailable / generation unknown / ambiguous / insufficient
  (samples < min_samples default 5) / stale (> stale_after_s default 120) → `UNKNOWN`;
  only with sufficient fresh data are thresholds applied:
  `HEALTHY` (rate ≥ suspect_pct 90, trailing failures ≤ 2, no alive/history contradiction),
  `SUSPECT` (rate 70–90 or trailing failures ≥ 3 or contradiction),
  `DEGRADED` (rate < degraded_pct 70). `FAILED` is never produced passively.
- Gaps: deltas > gap_threshold_s default 90 s, plus trailing `NO_NEW_OBSERVATIONS` gaps;
  no new history entries never counted as failures.
- Endpoint generation (C02): stable identity = instance + proxy name; generation token is
  an explicit operator assertion, not a verified endpoint fingerprint. Missing token →
  `GENERATION_UNKNOWN`; reused closed token → `AMBIGUOUS_HISTORY`; immutable fields under
  same token → `GENERATION_IMMUTABLE_FIELDS_CHANGED`; boundary cutoff persisted; old history
  never moves to a new generation; endpoint change without token update cannot be detected
  by WEM and is not claimed; no production YAML reading; no secrets as fingerprint.

## Storage (C04)
SQLite stdlib (`sqlite3`), schema `PRAGMA user_version=1`, WAL + synchronous FULL +
foreign_keys + busy_timeout 5000, `PRAGMA quick_check`, symlink refusal, DB/WAL/SHM 0600,
state dir created 0700, non-blocking flock. Tables: `meta`, `monitor_runs`, `proxy_generations`
(with persisted `boundary_cutoff_ns`), `observations` (UNIQUE `obs_key`), `api_failures`,
`observation_gaps`, `selected_exit_changes`, `observation_conflicts`, `run_group_state`.
Retention default 30 days across all operational tables, prune at most once per 24 h in a
transaction (no per-run VACUUM; high-water pages reused by SQLite; DB/WAL bounded by logical
retention). Failure rolls back without corrupting existing history; storage errors exit 5.
No raw API responses, no secrets.

## CLI and reports
Preserved MVP-1: `version`, `config validate`, `status --mihomo-fixture` (schema v1 mock)
and exit codes 0/1/2/3/4. Added schema v2 and:
- `monitor once --config FILE --live [--json]` (explicit live passive);
- `monitor once --config FILE --mock-fixture FILE [--db PATH] [--json]` (explicit offline);
- `status --config FILE --live [--window 15m|1h|24h|7d] [--json]` (DB read-only, no network);
- `history --config FILE --live [--proxy NAME] [--window W] [--limit N] [--json]` (DB only).
Live requires both `mihomo.mode="passive"` and `--live`; no automatic mock→live transition.
Exit codes: monitor 0 success/SKIPPED_OVERLAP; 3 run stored with degraded/suspect/unknown
diagnostic findings (not Monitor failure); 4 API failure; 5 storage failure; 2 invalid
config/usage/mode; 1 internal. status --live 0/3/2/5/1; history --live 0/2/5/1.
Systemd (future deployment): exit 0 and 3 are normal completion with diagnostic findings;
4/5/2 are technical failures. Human report compact for SSH and shows timestamp, API,
windows, profile, generation state, alive, per-series source/rate/samples/state/freshness/
gaps, selected exit, reserve, overall, `Automatic changes: DISABLED`, `NOT PRODUCTION QUALIFIED`.
No GUI/web/TUI.

## Security and fleet (C05)
Loopback-only API; unprivileged service user `wem`; deployment layout `/opt/wem` read-only,
`/etc/wem` 0750 root:wem, config/secret 0640 root:wem, `/var/lib/wem` 0700 wem:wem, DB/lock
0600, journald logs, systemd hardening (ProtectSystem=strict, ReadWritePaths state,
ReadOnlyPaths config/code, IPAddressDeny=any + IPAddressAllow=localhost, NoNewPrivileges,
RestrictAddressFamilies, UMask=0077, etc.). WEM has no write access to Mihomo configuration;
ordinary monitoring does not need root (installation/enablement does). Bearer secret is not
a read-only credential; WEM restrictions are application behavior only; mitigate with
loopback, isolation, file permissions, rotation and audit.
Fleet: one product for four autonomous VPS; per-instance config/DB/lock/allowlist/account
refs/schedule/history; no central server; no hardcoded names/IPs/topology/paths in core.
Profiles explicit: `DIRECT-WG` (EE first pilot candidate), `DIRECT-AWG`, `DIALER-WG`
(passive monitoring allowed; separate production qualification required; automatic changes
forbidden). No production qualification or deployment performed.

## Scheduling (reference for future deployment)
History depth 10 and ~85 s coverage for 10 entries in prior synthetic/owner summary implies
5 min interval loses most entries; 30 s recommended initial interval (configurable 10–300),
60 s fallback, pending runtime qualification. Planned systemd oneshot + timer (not
installed here): OnBootSec=45s, OnUnitActiveSec=30s, Persistent=false, timeout 25 s,
flock overlap guard, retention cleanup once per 24 h, no daemon; maintenance timer remains
future MVP-4.

## Future router portability
`FUTURE_ROUTER_PORTABILITY`: Keenetic / Netcraze / Entware / KAS Web / Go-port / router
deployment are deferred research directions only. Monitoring logic is kept independent from
systemd, intervals/retention/paths are configurable, and core code contains no hardcoded
Linux VPS paths. No router implementation, Entware packaging or KAS integration is present
or authorized in MVP-2.
