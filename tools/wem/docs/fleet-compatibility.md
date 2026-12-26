# WEM Fleet Compatibility (single product for four autonomous VPS)

Status: architecture record (WEM-04A); no fleet deployment exists. MVP-1 is a mock-only single-host diagnostic binary.

## Target architecture
- One source tree, one WEM version, no fork per VPS and no central control server.
- Per-instance configuration, allowlist, local history, account references, candidate pool and intervals.
- Autonomous operation of each instance; offline/failed peers do not block others.
- No hardcoded countries, server names, proxy names, IPs, API ports, filesystem paths or topology.
- Account references and provider configuration stay local per host.

## Profiles (see amendment #2)
| Profile | Transport/path | MVP-1 evidence level | Notes |
|---|---|---|---|
| DIRECT-WG | direct `wireguard` | `TESTED_MOCK` (eligible class) | first EE monitor-only pilot candidate |
| DIRECT-AWG | `wireguard` + `amnezia-wg-option` | `STATIC_ONLY` / `TESTED_MOCK` guard | observation-only UNKNOWN in MVP-1; `REQUIRES_RUNTIME_QUALIFICATION` |
| DIALER-WG | `wireguard` via `dialer-proxy` | `TESTED_MOCK` observation-only | UNKNOWN, no nested qualification; `MONITOR_ONLY` until qualified |

## Rollout order (each production step requires OWNER GO)
1. EE — monitor-only pilot.
2. EE — qualification and dry-run.
3. EE — permitted automatic maintenance.
4. Other direct profiles — sequential expansion.
5. Moscow AWG and DIALER-WG — separate qualification.

## Instance isolation checks already in MVP-1
- No global state, no storage files, no writes; two independent invocations with different configs/fixtures produce independent reports (`R23`, `TESTED_MOCK`).
- Future instances must keep independent intervals, allowlists, history and account references; multi-instance isolation gate remains `STATIC_ONLY` until runtime tests exist.

## Future acceptance gates and current evidence level
| Gate | Current level |
|---|---|
| MIHOMO_API_ADAPTER_PASS | `STATIC_ONLY` (mock adapter only; no real API call) |
| HISTORY_DEDUPLICATION_PASS | `NOT_IMPLEMENTED` (Scout duplicate collapse exists, Mihomo history does not) |
| ENDPOINT_GENERATION_TRACKING_PASS | `NOT_IMPLEMENTED` |
| FALSE_POSITIVE_PROTECTION_PASS | `TESTED_MOCK` for diagnostic rules; production `NOT_IMPLEMENTED` |
| COMMON_FAILURE_GUARD_PASS | `TESTED_MOCK` (G1–G5 mock guard) |
| SCOUT_PRODUCTION_MISMATCH_PASS | `NOT_IMPLEMENTED` (only synthetic diagnostic split) |
| PARTIAL_DEGRADATION_DETECTION_PASS | `TESTED_MOCK` (partial mock failures, Scout trend) |
| MONITOR_READ_ONLY_PASS | `NOT_IMPLEMENTED` (no Monitor) |
| TRANSACTION_ROLLBACK_PASS | `NOT_IMPLEMENTED` (no transaction/rollback engine) |
| SECRET_REDACTION_PASS | `TESTED_MOCK` (sentinel/tripwire tests; no live secrets) |
| DIRECT_AWG_QUALIFIED | `NOT_IMPLEMENTED` / `REQUIRES_RUNTIME_QUALIFICATION` |
| DIALER_WG_QUALIFIED | `NOT_IMPLEMENTED` / `REQUIRES_RUNTIME_QUALIFICATION` |
| MULTI_INSTANCE_ISOLATION_PASS | `STATIC_ONLY` / `TESTED_MOCK` (stateless invocations only) |

Levels must not be conflated: mock tests do not prove production behavior.
