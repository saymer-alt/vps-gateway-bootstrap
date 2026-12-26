# WEM Roadmap

Status record (updated WEM-M2-02). **NOT PRODUCTION QUALIFIED.** Nothing below is authorized
for production except after separate OWNER GO.

## Now — MVP-1 (implemented, mock-only)
- Strict config validation, mock Mihomo inventory/delay, Scout v0.19.0 schema v1 parsing,
  health states, G1–G5 mass guard, JSON/human reports, `automatic_changes_allowed=false`.
- Evidence: 83 tests PASS on Python 3.8.13 (synthetic only); preserved unchanged in MVP-2.

## Now — MVP-2 (implemented and locally verified, NOT production qualified)
- `0.2.0-mvp2`: passive `MONITOR_ONLY` loopback HTTP client, SQLite history storage,
  dedup/conflict/gap handling, metrics windows 15m/1h/24h/7d, explicit operator generation
  tracking with `GENERATION_UNKNOWN`/`AMBIGUOUS_HISTORY`, selected exit/reserve observation,
  schema v2 CLI (`monitor once`, `status --live`, `history --live`), human/JSON reports.
- Evidence: 125 tests PASS on Python 3.8.13 (83 MVP-1 + 42 MVP-2 synthetic loopback/temp DB),
  covering M2-T01…M2-T34 and coordinator corrections C01–C05. No real Mihomo API, Scout,
  WARP registration, systemd install, deployment or production calls.
- Limits: no runtime/production qualification; generation is an operator assertion (API does
  not expose endpoint identity); no automatic endpoint-change detection; no maintenance.

## Next — MVP-3 (planned; not started)
Qualification/dry-run workflows, nested/dialer cascade diagnostics and upstream-vs-nested
failure separation, replacement planning/candidate comparison, `DRY_RUN`; runtime
qualification of passive monitor on an authorized laboratory/first-stage environment;
systemd units are operator/deployment concerns prepared later, not implemented here.

## Final — MVP-4 (planned)
`AUTO_MAINTENANCE` only after gates, two independent systemd timers, configuration invariants,
endpoint-only managed changes, post-check and rollback, fleet rollout per
`fleet-compatibility.md`.

## Deferred research — router portability
`FUTURE_ROUTER_PORTABILITY`: Keenetic / Netcraze / Entware / KAS Web / Go-port / router
deployment are deferred research directions only. No implementation, packaging or deployment.
Core monitor logic keeps systemd-independent structure and configurable paths/intervals/
retention; no hardcoded Linux VPS paths in core.

## Acceptance gates (current evidence level)
See `fleet-compatibility.md`: local synthetic evidence for adapter/dedup/generation/read-only/
redaction/multi-instance now; production qualification remains false for all profiles.
