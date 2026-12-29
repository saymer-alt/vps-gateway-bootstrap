# WEM Regression Backlog (R01–R23)

Scope: preserved WEM-04A matrix updated by WEM-M2-02. Categories:
`IMPLEMENTED_AND_TESTED` (synthetic/mock/local loopback), `PARTIALLY_SUPPORTED`,
`DEFERRED_TO_MVP3` (qualification/dry-run/functional diagnostics), `DEFERRED_TO_MVP4`
(maintenance/apply/rollback), `REQUIRES_PRODUCTION_QUALIFICATION`.
All MVP-2 evidence is local synthetic/loopback tests only; no production PASS is claimed.
M2-02 total tests: 125 PASS on Python 3.8.13 (83 MVP-1 + 42 MVP-2).

| ID | Scenario | Category | Evidence / expected behavior |
|---|---|---|---|
| R01 | Scout PASS, Mihomo FAIL | IMPLEMENTED_AND_TESTED | MVP-1 active all-FAIL semantics preserved; Monitor never invokes Scout. |
| R02 | Scout PASS, repeat Scout FAIL | IMPLEMENTED_AND_TESTED | MVP-1 trend rules preserved. |
| R03 | Alive=true with high historical failure share | IMPLEMENTED_AND_TESTED (local synthetic) | MVP-2 history metrics + contradiction/threshold classification; M2-T23/T33/C01. |
| R04 | Alive=false after successful checks | IMPLEMENTED_AND_TESTED | MVP-1 preserved; alive/history contradiction covered M2-T23. |
| R05 | Three WG simultaneously unstable | IMPLEMENTED_AND_TESTED | MVP-1 G3 preserved; M2-T24 simultaneous degradation summary (no auto action). |
| R06 | Re-reading one Mihomo history | IMPLEMENTED_AND_TESTED (local synthetic) | MVP-2 dedup UNIQUE obs_key; M2-T01 duplicate not double counted. |
| R07 | Mihomo restart and old history disappearance | IMPLEMENTED_AND_TESTED (local synthetic) | MVP-2 keeps persisted history, records gap, no fabricated failures; M2-T06/T22. |
| R08 | API unavailable | IMPLEMENTED_AND_TESTED | MVP-1 preserved; M2 live API failure mapping + exit 4, `UNKNOWN`, no fabricated observations; M2-T09/T10/T29/T32. |
| R09 | Stale measurements | IMPLEMENTED_AND_TESTED | MVP-1 preserved; M2 freshness/stale → `UNKNOWN` precedence; M2-T06/T22/C01. |
| R10 | Insufficient sample | IMPLEMENTED_AND_TESTED | MVP-1 preserved; M2 insufficient → `UNKNOWN` even with low rate; M2-C01. |
| R11 | Endpoint change under same proxy name | PARTIALLY_SUPPORTED | MVP-2 explicit operator generation token, conservative boundary cutoff, `GENERATION_UNKNOWN`/`AMBIGUOUS_HISTORY`; BOUNDARY tested M2-T07/T08/C02. API does not expose endpoint identity: automatic detection is NOT possible/claimed. |
| R12 | HTTP PASS while UDP/DNS broken | DEFERRED_TO_MVP3 | No UDP/DNS functional tests in passive MVP-2; not claimed. |
| R13 | New endpoint not better than old | DEFERRED_TO_MVP3 | History source exists but endpoint comparison/replacement planning not implemented; not claimed. |
| R14 | No suitable replacement available | DEFERRED_TO_MVP3 | Reserve observation only (M2-T25); candidate pool/replacement planning not implemented. |
| R15 | Failed replacement and rollback | DEFERRED_TO_MVP4 | No apply/transaction/rollback engine; automatic changes disabled. |
| R16 | Corrupted/interrupted history write | IMPLEMENTED_AND_TESTED (local synthetic) | SQLite transactions/WAL/quick_check/corruption fail-closed; M2-T17 interrupted transaction, M2-T19 retention, M2-T32 schema/corruption. |
| R17 | Concurrent Monitor and Maintenance | PARTIALLY_SUPPORTED | Monitor overlap protected by flock + DB lock (M2-T18/T20); Maintenance does not exist yet; full R17 deferred to MVP3. |
| R18 | Nested failure with healthy direct WG | PARTIALLY_SUPPORTED | DIALER-WG passive observation only; direct/nested qualification deferred; no Scout calls. |
| R19 | DIRECT-AWG preserving options | PARTIALLY_SUPPORTED | Explicit profile config; AWG fields not assumed in API; passive monitoring only; separate production qualification required. |
| R20 | DIALER-WG and upstream transport failure | PARTIALLY_SUPPORTED | Passive observation/profile validation only; separate qualification; no nested diagnosis in MVP-2. |
| R21 | DIALER-WG direct Scout PASS, dialer path FAIL | PARTIALLY_SUPPORTED | Monitor never invokes Scout; nested qualification deferred. |
| R22 | Fail-closed and no permission to change | IMPLEMENTED_AND_TESTED | MVP-1 preserved; M2 reports `automatic_changes_allowed=false`; method/path allowlist and absence of mutation checks M2-T26/T27. |
| R23 | Two independent WEM instances with different configs | IMPLEMENTED_AND_TESTED (local synthetic) | Stateless MVP-1 preserved; M2 per-instance DB/lock/config isolation tested M2-T21. |

## Test locations in M2-02
- `tests/test_mvp2_history_storage.py` — T01–T08, T16, T17, T19, T22, T23, T33, C01–C05.
- `tests/test_mvp2_transport.py` — T09–T15, T18, T20, T21, T24–T32.
- `tests/test_mvp2_config_cli.py` — schema v2/config/CLI/report contract, T30/T31/T34, C05.
- Existing MVP-1 files preserved: `test_cli.py` (version assertions updated to 0.2.0-mvp2),
  `test_safety.py` (single designated `http_client.py` network-import allowlist; all other
  modules remain network-free), `test_config.py`, `test_health.py`, `test_scout.py`,
  `test_regression_wem04.py`.

## Deferred acceptance structure
- MVP3: qualification/dry-run, nested/cascade functional diagnostics, Monitor/Maintenance
  overlap completion, replacement planning/candidate comparison, UDP/DNS qualification.
- MVP4: permitted automatic maintenance, transactional apply/post-check/rollback.
  (MVP-4 local transaction implementation/qualification is synthetic/loopback only;
  production automatic changes remain disabled.)
- Production qualification for EE, DIRECT-AWG and DIALER-WG requires OWNER GO and runtime
  evidence; no production tests were performed in M2-02.

## MVP-4 operational backlog (added WEM-M4-02, not implemented)

- **POSSIBLE_UPSTREAM_NETWORK_INCIDENT** — `OPEN_BACKLOG`, scope deferred; do not expand
  MVP-4 implementation. OWNER observation on the EE VPS (2026-12-26 ~23:36 MSK): common
  degradation of three WARP connections followed by partial spontaneous recovery; the
  hoster reported connectivity problems on 26.12.2026; the pilot VPS IP was not in the
  published affected-subnet list and causal relation is **NOT_ESTABLISHED**. Real IPs and
  operational evidence are not included in public files.
- Required follow-up items:
  1. **Independent direct-network control checks** — bounded direct egress/reachability
     checks independent of Mihomo/WARP endpoints (time-separated, with source/timestamp
     metadata; no external WARP scans or production changes without separate OWNER GO).
  2. **Distinguish endpoint failure from shared upstream failure** — correlate WARP/
     Mihomo evidence with independent direct controls; historical share alone never proves
     endpoint failure or a cause; shared upstream failure must not trigger endpoint
     replacement.
  3. Keep `UNKNOWN`, stale/insufficient evidence, common-failure guard and fail-closed
     routing semantics; no automatic mass replacement.
- Status: backlog only; no production probe, no new external scan, no automatic action.
