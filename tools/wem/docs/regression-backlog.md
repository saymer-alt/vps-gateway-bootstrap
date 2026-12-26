# WEM Regression Backlog (R01–R23)

Scope: WEM-04A regression matrix. MVP-1 implements only diagnostic-core scenarios against synthetic fixtures. No fake PASS for missing components.

Categories: `IMPLEMENTED_AND_TESTED` (mock diagnostic core), `PARTIALLY_SUPPORTED`, `DEFERRED_TO_MVP2` (history/monitor), `DEFERRED_TO_MVP3` (qualification/dry-run/functional diagnostics), `DEFERRED_TO_MVP4` (maintenance/apply/rollback), `REQUIRES_PRODUCTION_QUALIFICATION`.

| ID | Scenario | Category | MVP-1 evidence / expected future behavior |
|---|---|---|---|
| R01 | Scout PASS, Mihomo FAIL | IMPLEMENTED_AND_TESTED | Active all-FAIL yields `FAILED`/exit 4 even with fresh Scout 0%; active evidence overrides Scout positive. |
| R02 | Scout PASS, repeat Scout FAIL | IMPLEMENTED_AND_TESTED | Fresh 0% -> 99% yields `DEGRADED` (`SCOUT_HIGH_LOSS`, `DEGRADATION_TREND`). |
| R03 | Alive=true with high historical failure share | DEFERRED_TO_MVP2 | Needs Mihomo history analytics (success rate, streaks). MVP-1 does not compute history metrics. |
| R04 | Alive=false after successful checks | IMPLEMENTED_AND_TESTED | Delay 200 + alive=false -> `UNVERIFIED`/`SUSPECT`, never HEALTHY/FAILED. |
| R05 | Three WG simultaneously unstable | IMPLEMENTED_AND_TESTED | G3 active, all final `UNKNOWN`, evidence_state retained, overall UNKNOWN, exit 3. |
| R06 | Re-reading one Mihomo history | DEFERRED_TO_MVP2 | Needs history storage/dedup. Scout duplicate collapse is implemented separately. |
| R07 | Mihomo restart and old history disappearance | DEFERRED_TO_MVP2 | Needs history persistence, restart detection, observation gaps. |
| R08 | API unavailable | IMPLEMENTED_AND_TESTED | Inventory/version API errors -> `UNKNOWN` + `MIHOMO_API_ERROR`; delay 404 is per-proxy `UNKNOWN` only. |
| R09 | Stale measurements | IMPLEMENTED_AND_TESTED | Stale reports excluded; fresh evidence has priority; stale negative cannot downgrade fresh positive. |
| R10 | Insufficient sample | IMPLEMENTED_AND_TESTED | `SAMPLE_SIZE_UNKNOWN` note when count null; `THRESHOLD_STATISTICALLY_UNRESOLVED`; 10% DEGRADED, 0% not HEALTHY. |
| R11 | Endpoint change under same proxy name | PARTIALLY_SUPPORTED | Current endpoint resolved from snapshot; old-endpoint Scout data does not match (`SCOUT_NO_MATCH`). Endpoint generation tracking is `NOT_IMPLEMENTED` (MVP2). |
| R12 | HTTP PASS while UDP/DNS broken | DEFERRED_TO_MVP2 | MVP-1 has no UDP/DNS functional tests; HTTP delay PASS is only transport-level + alive. |
| R13 | New endpoint not better than old | DEFERRED_TO_MVP2 | Needs endpoint comparison/history; no replacement engine in MVP-1. |
| R14 | No suitable replacement available | DEFERRED_TO_MVP2 | Needs candidate pool/qualification/planning. |
| R15 | Failed replacement and rollback | DEFERRED_TO_MVP4 | No apply/transaction/rollback engine. |
| R16 | Corrupted/interrupted history write | DEFERRED_TO_MVP2 | No history storage engine yet. |
| R17 | Concurrent Monitor and Maintenance | DEFERRED_TO_MVP3 | Monitor/Maintenance not implemented; future locking/overlap guard required. |
| R18 | Nested failure with healthy direct WG | PARTIALLY_SUPPORTED | Direct WG evaluated HEALTHY; nested/dialer UNKNOWN observation-only (`NESTED_PATH_OBSERVATION_ONLY`); overall UNKNOWN. Nested failure diagnosis deferred. |
| R19 | DIRECT-AWG preserving options | PARTIALLY_SUPPORTED | `amnezia-wg-option` present -> observation-only `UNKNOWN` (`DIRECT_AWG_REQUIRES_QUALIFICATION`); fixture/options unchanged. Full AWG qualification `REQUIRES_PRODUCTION_QUALIFICATION`. |
| R20 | DIALER-WG and upstream transport failure | PARTIALLY_SUPPORTED | Nested path UNKNOWN observation-only; distinguishing upstream vs nested failure deferred to MVP3; `DIALER_WG_QUALIFIED` requires runtime qualification. |
| R21 | DIALER-WG direct Scout PASS, dialer path FAIL | PARTIALLY_SUPPORTED | Direct Scout for nested endpoint yields `SCOUT_PATH_NOT_APPLICABLE`; never HEALTHY; dialer path qualification deferred. |
| R22 | Fail-closed and no permission to change | IMPLEMENTED_AND_TESTED | Invalid inputs exit 2 / UNKNOWN; every report `automatic_changes_allowed=false`; no config writes. |
| R23 | Two independent WEM instances with different configs | IMPLEMENTED_AND_TESTED | Stateless invocations produce independent reports; no files created. Full multi-instance runtime isolation `STATIC_ONLY`. |

## Deferred acceptance structure
- MVP2: passive Monitor, Mihomo API adapter (read-only), history storage/dedup/generation tracking/restart/gaps, functional diagnostics, endpoint comparison/candidate pool.
- MVP3: qualification and dry-run, nested/cascade functional diagnostics, Monitor/Maintenance overlap protection, update plans.
- MVP4: permitted automatic maintenance, transactional apply/post-check/rollback.
- Production qualification for EE, DIRECT-AWG and DIALER-WG requires OWNER GO and runtime evidence.
