# WEM Architecture Amendments (WEM-04A; updated by WEM-M2-02)

Status: implementation record. **MVP-2 `0.2.0-mvp2` implements passive monitoring and history
(`MONITOR_ONLY`) but remains NOT PRODUCTION QUALIFIED.** `automatic_changes_allowed=false`.
Labels used: `IMPLEMENTED`, `TESTED_MOCK`, `TESTED_LOCAL_SYNTHETIC`, `STATIC_ONLY`, `PLANNED`,
`REQUIRES_RUNTIME_QUALIFICATION`, `REQUIRES_PRODUCTION_QUALIFICATION`.
MVP-1 mock diagnostics are preserved; MVP-2 adds passive Mihomo API transport, SQLite history,
metrics, generation tracking, monitor CLI and read-only status/history. No maintenance,
endpoint replacement, reload, rollback, production deployment or real Mihomo call is
implemented or authorized by this record. See `docs/mvp2-contracts.md` and M2-02 evidence.

## Amendment #1 — operational diagnostics (Mihomo + functional checks)

- Mihomo plus functional end-to-end checks are the primary source of operational diagnostics.
- WARP Scout is candidate discovery/pre-qualification only. `Scout PASS != production PASS`.
- Must distinguish at least: endpoint failure, test-account failure, production-account failure, DNS failure, TCP/HTTPS failure, UDP failure, nested-transport failure, shared-network failure, Mihomo/API failure, diagnostic-adapter failure.
- HTTP health-check failure rate is not ICMP packet loss.
- `delay=0` in Mihomo history means failed check, not zero latency.
- Historical error share alone does not justify `FAILED`/`DEGRADED` without HEALTH-CONTRACT confirmation. Preserve `observation` / `evidence_state` / final `state`.

### Owner observations used as synthetic regression basis

Scout (aggregate): 420 endpoints checked, 351 working, 350 at 0% loss, one working at 77% loss, 67 torn down, 2 other failures without detail; of 6 selected candidates only 3 passed the 100-packet repeat; one candidate degraded 0% -> 99%; external ICMP stayed 6 ms while tunnel delay rose 6 -> 4202 ms; one candidate passed repeat on an alternative UDP port. Cause not established.

Mihomo history (synthetic names, ~2 minutes, 10 records ~85 s): WG-A `alive=true` delays `0,0,21,22,21,21,16`; WG-B `alive=false` `0,0,12,0,11,19,0,0,0,0`; WG-C `alive=true` `0,0,0,0,0,0,15,21,21,13`. Expected aggregate: 12/27 success, 15/27 failure; WG-A 5 success/2 fail/71.4%/mean 20.2/median 21/trailing success 5/max failure streak 2; WG-B 3/7/30%/14/12/0/4/4; WG-C 4/6/40%/17.5/18/4/0/6. Interpretation: all three show recent instability; WG-B unavailable at snapshot; WG-A/WG-C show recovery signs; observation window insufficient; cause unknown; mass automatic replacement prohibited; confirming diagnostics required; fallback exits unchanged.

MVP-1 capability gap: it does not compute historical success rate/streaks/mean/median, does not persist history, and does not diagnose Mihomo history. These are recorded in `CAPABILITY-GAP-MATRIX.md` (WEM-04A acceptance artifact) and `regression-backlog.md`, not implemented.

## Amendment #1 — future Monitor and Maintenance

### WEM Monitor (PLANNED)
Passive collection only: proxy inventory, alive, history/timestamps, success/failure checks, success/failure streak, mean/median delay, success rate, selected fallback exit, selected-exit changes, reserve state, freshness and observation gaps. It must never initiate delay API calls, switches, reloads or Scout. Preliminary interval 5 minutes; investigate real history depth/update cadence (10 records covered ~85 s, so consider 30–60 s or justified alternative).

### WEM Maintenance (PLANNED)
Preliminary once per day: history analysis, degradation confirmation, functional diagnostics, reserve pool check, Scout only if needed, replacement plan, apply only in permitted mode, post-check, rollback. Two independent systemd timers preferred; no permanent daemon without justification.

### History storage requirements (PLANNED; no engine in MVP-1)
Retention 30 days. Must deduplicate re-read history; preserve timestamp precision; identify check source; track endpoint generation and distinguish old/new endpoint of one proxy; handle Mihomo restart; detect observation gaps; missing measurement is not failure; API failure is not WARP failure; bounded size; crash-safe writes; concurrent-writer protection. Unknown endpoint generation must not drive automatic replacement without extra confirmation. SQLite (stdlib) vs JSONL selection is deferred with justification in a future stage.

## Amendment #2 — three Moscow-compatible profiles

### DIRECT-WG
Direct WireGuard. First pilot: ordinary direct WG endpoints on EE. `IMPLEMENTED` diagnostic class in MVP-1 (mock only).

### DIRECT-AWG
WireGuard with `type: wireguard`, `amnezia-wg-option` present, `persistent-keepalive: 25`, `remote-dns-resolve: true`, used as last-resort fallback. AmneziaWG options must never be changed during endpoint replacement. Ordinary WG tests are not proof of AWG capability.
MVP-1 behavior (`TESTED_MOCK`): when `amnezia-wg-option` is present, the proxy is observation-only `UNKNOWN` with reason `DIRECT_AWG_REQUIRES_QUALIFICATION`; no HEALTHY/FAILED from ordinary WG mock delay. Full AWG qualification: `REQUIRES_RUNTIME_QUALIFICATION`.

### DIALER-WG
WireGuard via upstream `dialer-proxy`: `type: wireguard`, `mtu: 1280`, `remote-dns-resolve: true`, `dialer-proxy: <synthetic upstream>`, dedicated exit group, fail-closed via `REJECT`, existing local diagnostic mixed listener. Direct Scout PASS does not prove production dialer path. Diagnostics must separate upstream transport failure from nested WireGuard failure. Existing diagnostic listeners only after route/verification semantics are confirmed. If cascade cannot be reliably qualified: `MONITOR_ONLY`.
MVP-1 behavior (`TESTED_MOCK`): nested/dialer path is observation-only `UNKNOWN` (`NESTED_PATH_OBSERVATION_ONLY`, direct Scout `SCOUT_PATH_NOT_APPLICABLE`); never HEALTHY/FAILED. Cascade qualification: `REQUIRES_RUNTIME_QUALIFICATION`.

### Configuration invariants (PLANNED; MVP-1 never writes configs)
Future WEM must preserve private/public keys, reserved/account parameters, AmneziaWG options, MTU, persistent-keepalive, DNS, remote-dns-resolve, dialer-proxy, interface/routing parameters, proxy groups, rules, fail-closed, listeners, provider configuration. Only explicitly managed endpoint fields may change. Current MVP changes nothing.

### Future operating modes (NOT CLI commands in MVP-1)
`MONITOR_ONLY`, `DRY_RUN`, `AUTO_MAINTENANCE`. MVP-1 keeps `automatic_changes_allowed=false`.

## WEM-M2-02 implementation record (0.2.0-mvp2)

- `MONITOR_ONLY` implemented: passive loopback HTTP (`GET /version`, `GET /proxies`; optional
  targeted `GET /proxies/{name}`), SQLite WAL storage, dedup/conflicts, gaps, selected exit
  and reserve observation, metrics windows 15m/1h/24h/7d, schema v2 CLI (`monitor once`,
  `status --live`, `history --live`), human/JSON reports. Evidence level: local synthetic
  loopback tests only (`TESTED_LOCAL_SYNTHETIC`); no real Mihomo/pilot runtime test.
- Coordinator contract fixes C01–C05 applied and tested: state precedence (insufficient/stale/
  unknown generation/API unavailable → `UNKNOWN`, never `FAILED` passively); generation token
  is operator assertion (no automatic endpoint detection claim; persisted conservative
  boundary cutoff; ambiguous reuse → `AMBIGUOUS_HISTORY`); main/extra series separate and no
  raw URL storage; bounded retention 30 days across all operational tables, 0700/0600
  permissions, no per-run VACUUM; configurable interval/retention and no hardcoded VPS paths.
- `FUTURE_ROUTER_PORTABILITY` recorded (Keenetic/Netcraze/Entware/KAS/Go-port) as deferred
  research only; no router deployment/code.
- Still `PLANNED`/`REQUIRES_PRODUCTION_QUALIFICATION`: systemd units deployment, EE pilot,
  real Mihomo runtime qualification, DIRECT-AWG and DIALER-WG qualification, DRY_RUN,
  AUTO_MAINTENANCE, replacement planning/apply/rollback (MVP-3/MVP-4).

