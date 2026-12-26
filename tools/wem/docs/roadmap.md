# WEM Roadmap

Status record (WEM-04A). MVP-1 is mock-only and NOT production ready. Nothing below is authorized for production except after separate OWNER GO.

## Now — MVP-1 (implemented, mock-only)
- Strict config validation, mock Mihomo inventory/delay, Scout v0.19.0 schema v1 parsing, health states, G1–G5 mass guard, JSON/human reports, `automatic_changes_allowed=false`.
- Evidence: 64 original + 19 WEM-04A regression tests PASS on Python 3.8.13 (synthetic only).
- Limitations: no real API/Scout/network, no history analytics/storage, no Monitor/Maintenance, no AWG/DIALER qualification, no config edits.

## Next — MVP-2 (planned, not started)
Passive read-only Monitor and history storage under the requirements in `architecture-amendments.md`; real Mihomo API adapter with strict fixtures/tests; history dedup, timestamp precision, check source, endpoint generation tracking, restart/gap detection; functional diagnostics; capability gaps from WEM-04A closed without weakening fail-closed rules.

## Later — MVP-3 (planned)
Qualification/dry-run, nested/dialer cascade diagnostics and upstream-vs-nested failure separation, overlapping Monitor/Maintenance guard, replacement planning and candidate comparison, `MONITOR_ONLY`/`DRY_RUN` operating modes.

## Final — MVP-4 (planned)
`AUTO_MAINTENANCE` only after gates, two independent systemd timers, configuration invariants, endpoint-only managed changes, post-check and rollback, fleet rollout per `fleet-compatibility.md`.

## Acceptance gates (current evidence level)
See `fleet-compatibility.md`: MIHOMO_API_ADAPTER_PASS, HISTORY_DEDUPLICATION_PASS, ENDPOINT_GENERATION_TRACKING_PASS, FALSE_POSITIVE_PROTECTION_PASS, COMMON_FAILURE_GUARD_PASS, SCOUT_PRODUCTION_MISMATCH_PASS, PARTIAL_DEGRADATION_DETECTION_PASS, MONITOR_READ_ONLY_PASS, TRANSACTION_ROLLBACK_PASS, SECRET_REDACTION_PASS, DIRECT_AWG_QUALIFIED, DIALER_WG_QUALIFIED, MULTI_INSTANCE_ISOLATION_PASS. Levels are never promoted without runtime evidence.
