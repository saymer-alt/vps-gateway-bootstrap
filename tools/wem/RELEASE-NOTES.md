# WEM 0.1.0-mvp1 Release Notes

Release: `wem-0.1.0-mvp1.tar.gz`
Version: `0.1.0-mvp1` (single source: `wem/__init__.py`; CLI `wem version` prints `wem 0.1.0-mvp1`).
License: MIT (see `LICENSE`).
Status: **MVP-1 mock-only diagnostics — NOT PRODUCTION READY.**

## Implemented in this release
- Strict JSON configuration validation (schema version 1, unknown fields/duplicates/NaN rejected, mock-only mode).
- Mock Mihomo API adapter (`/version`, `/proxies`, `/proxies/{name}`, mock delay) from synthetic fixture JSON; no sockets/HTTP.
- Synthetic WARP Scout v0.19.0 JSON schema v1 adapter for JSON and NDJSON stream inputs; no Scout execution.
- Allowlist inventory and endpoint/path/transport resolution.
- Health classification: `HEALTHY`, `SUSPECT`, `DEGRADED`, `FAILED`, `UNKNOWN` with `evidence_state`/final `state` distinction.
- Diagnostic mass-degradation guard G1–G5 (report-only); `automatic_changes_allowed=false` always.
- Human-readable and `--json` reports; deterministic exit codes 0/1/2/3/4.
- 83 synthetic tests (64 original WEM-03A + 19 WEM-04A regressions) PASS on Python 3.8.13.
- WEM-04A fixes included: large-integer validation; per-proxy delay 404 handling; exact proxy type matching; nanosecond timestamps; `measured=true` null-loss rejection; strict fixture body parsing; `FRESHNESS_UNKNOWN`; `SAMPLE_SIZE_UNKNOWN`; DIRECT-AWG qualification guard; snapshot name validation; semver-like Scout version validation.

## Limitations (not implemented; not claimed)
- No real Mihomo API adapter; no network/HTTP/socket calls.
- No Mihomo history analytics, history storage, retention, dedup or endpoint generation tracking.
- No Monitor or Maintenance components, timers, daemon, locking or automatic operation.
- No real Scout scans, process execution or WARP registration.
- No UDP/DNS functional qualification; no real account/production qualification.
- No endpoint modification/replacement, configuration write, reload, transaction or rollback engine.
- DIRECT-AWG and DIALER-WG are not production-qualified; DIRECT-AWG remains conservative `UNKNOWN` / observation-only until separate qualification. Presence of `amnezia-wg-option` in API is not assumed guaranteed; MVP-2 should research explicit profile definition via WEM configuration.
- No systemd/cron/pip packages/Docker/installer; no production deployment.
- Production deployment is prohibited with this release.

## Preserved architecture amendments (not implemented here)
- Amendment #1: Mihomo + functional checks are the primary operational diagnostics; WARP Scout is candidate discovery/pre-qualification only (`Scout PASS != production PASS`); Monitor/Maintenance and history deduplication/endpoint generation tracking remain future work.
- Amendment #2: DIRECT-WG (EE first pilot), DIRECT-AWG (Moscow, separate qualification), DIALER-WG (Moscow, separate qualification); `MONITOR_ONLY`, `DRY_RUN`, `AUTO_MAINTENANCE` are future modes, not MVP-1 CLI commands.
- Four autonomous WEM instances (one codebase/version, per-instance config/allowlist/history/account refs/intervals), no central server; EE first pilot, Moscow AWG/DIALER-WG separate qualification; fail-closed preserved; mass automatic replacements prohibited.
- Details: `docs/architecture-amendments.md`, `docs/fleet-compatibility.md`, `docs/regression-backlog.md`, `docs/roadmap.md`.

## Release archive contents
`wem/` package, `README.md`, `RELEASE-NOTES.md`, `LICENSE`, synthetic `examples/` (config, healthy Mihomo fixture, Scout fixture, degraded/UNKNOWN fixture), and `docs/` architecture records. Tests and full repository checkout are not required to run the release and are excluded from the release archive; the full source snapshot with tests is in the WEM-05A acceptance artifacts.
