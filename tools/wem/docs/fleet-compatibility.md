# WEM Fleet Compatibility (single product for four autonomous VPS)

Status: updated after WEM-M2-02 (`0.2.0-mvp2`). **NOT PRODUCTION QUALIFIED; no fleet
deployment exists.** Evidence below is local synthetic/loopback only unless marked otherwise.

## Target architecture
- One source tree, one WEM version, no fork per VPS and no central control server.
- Per-instance configuration, allowlist, SQLite database, lock file, history, account
  references, candidate pool, schedule and intervals.
- Autonomous operation of each instance; offline/failed peers do not block others.
- No hardcoded countries, server names, proxy names, IPs, API ports, filesystem paths or
  topology in core logic; examples/docs use synthetic placeholders.
- Account references and provider configuration stay local per host.

## Profiles (explicit WEM config `profile`)
| Profile | Transport/path | MVP-2 evidence level | Notes |
|---|---|---|---|
| DIRECT-WG | direct `wireguard` | `TESTED_LOCAL_SYNTHETIC` (config/validation/passive monitor pipeline); MVP-1 `TESTED_MOCK` | first EE monitor-only pilot candidate; production qualification pending |
| DIRECT-AWG | `wireguard` + explicit profile/AWG options in Mihomo; API does not expose AWG fields | `TESTED_MOCK` / config validation only; `REQUIRES_PRODUCTION_QUALIFICATION` | passive monitoring allowed; separate qualification required; never infer AWG from API alone; never change AWG options |
| DIALER-WG | `wireguard` via `dialer-proxy` (nested) | `TESTED_MOCK` / profile validation; `REQUIRES_PRODUCTION_QUALIFICATION` | passive monitoring allowed; separate qualification; no direct-Scout-as-proof; no nested diagnostics in MVP-2 |

## Rollout order (each production step requires OWNER GO)
1. EE — monitor-only pilot after M2-02 acceptance and pilot prerequisites.
2. EE — qualification and dry-run (MVP-3).
3. EE — permitted automatic maintenance (MVP-4).
4. Other direct profiles — sequential expansion.
5. Moscow AWG and DIALER-WG — separate qualification.

## Instance isolation
- MVP-2 uses per-instance config (unique `instance_id`), SQLite DB path, lock path, allowlist,
  generations and history; tested locally M2-T21 with two instances and separate state dirs.
- No global mutable state or central server; one instance API failure does not affect another
  (M2-T21). Production multi-instance runtime isolation still requires pilot evidence.

## Acceptance gates and current evidence level
| Gate | Current level |
|---|---|
| MIHOMO_API_ADAPTER_PASS | `TESTED_LOCAL_SYNTHETIC` (loopback synthetic HTTP server; no real Mihomo call) |
| HISTORY_DEDUPLICATION_PASS | `TESTED_LOCAL_SYNTHETIC` (M2-T01/T04/T05) |
| ENDPOINT_GENERATION_TRACKING_PASS | `TESTED_LOCAL_SYNTHETIC` (operator token/boundary/unknown/ambiguous; no API fingerprint; M2-T07/T08/C02) |
| FALSE_POSITIVE_PROTECTION_PASS | `TESTED_MOCK` (MVP-1) + `TESTED_LOCAL_SYNTHETIC` history precedence; production not implemented |
| COMMON_FAILURE_GUARD_PASS | `TESTED_MOCK` (MVP-1 G1–G5) + local degradation summary (M2-T24); production not implemented |
| SCOUT_PRODUCTION_MISMATCH_PASS | `NOT_IMPLEMENTED` (Monitor never invokes Scout) |
| PARTIAL_DEGRADATION_DETECTION_PASS | `TESTED_MOCK` (MVP-1) + `TESTED_LOCAL_SYNTHETIC` per-proxy history states |
| MONITOR_READ_ONLY_PASS | `TESTED_LOCAL_SYNTHETIC` (allowlist/method-path/absence of mutations M2-T26/T27) |
| TRANSACTION_ROLLBACK_PASS | `NOT_IMPLEMENTED` (no maintenance/apply/rollback; SQLite transaction safety tested M2-T17) |
| SECRET_REDACTION_PASS | `TESTED_MOCK` + `TESTED_LOCAL_SYNTHETIC` secret file/redaction (M2-T15/T31) |
| DIRECT_AWG_QUALIFIED | `NOT_IMPLEMENTED` / `REQUIRES_PRODUCTION_QUALIFICATION` |
| DIALER_WG_QUALIFIED | `NOT_IMPLEMENTED` / `REQUIRES_PRODUCTION_QUALIFICATION` |
| MULTI_INSTANCE_ISOLATION_PASS | `TESTED_LOCAL_SYNTHETIC` (M2-T21); production not qualified |

Levels must not be conflated: synthetic loopback tests do not prove production behavior.
`PRODUCTION_QUALIFIED=false`; `AUTOMATIC_CHANGES_ALLOWED=false`.

## Future router portability
`FUTURE_ROUTER_PORTABILITY` (Keenetic/Netcraze/Entware/KAS/Go-port) is deferred research
only. Core monitor logic is systemd-independent and path/interval/retention configurable; no
router implementation or deployment exists.
