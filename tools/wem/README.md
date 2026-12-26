# WEM — WARP Endpoint Manager (MVP-1)

**NOT PRODUCTION READY.** This is the autonomous, mock-only MVP-1 diagnostic tool approved for `tools/wem/` in the VPS gateway repository. It does not touch production VPS, Mihomo, Cloudflare, WARP accounts, or Scout.

## Purpose

MVP-1 provides a small read-only diagnostic/inventory tool for explicitly allowlisted WARP endpoints in Mihomo:

- strict JSON configuration validation;
- mock Mihomo API inventory (`/version`, `/proxies`, `/proxies/{name}`, mock delay responses);
- synthetic WARP Scout v0.19.0 JSON schema v1 parsing (normal CLI JSON and NDJSON stream);
- formal health states `HEALTHY`, `SUSPECT`, `DEGRADED`, `FAILED`, `UNKNOWN`;
- diagnostic mass-degradation guard (G1–G5);
- human-readable and `--json` reports with `automatic_changes_allowed=false` always.

No real network calls, HTTP requests, sockets, Scout execution, subprocesses, secret-file reads, Mihomo writes, reloads, YAML parsing, or automatic endpoint changes exist in MVP-1. Only synthetic fixtures and mock data are supported.

## Requirements

- Python 3.8+ (verified on Python 3.8.13); standard library only; no installation required.
- Run from the repository root without installing a package:

```bash
PYTHONPATH=tools/wem python3 -m wem --help
```

## CLI examples

```bash
PYTHONPATH=tools/wem python3 -m wem --help
PYTHONPATH=tools/wem python3 -m wem version
PYTHONPATH=tools/wem python3 -m wem config validate --config wem.json --json
PYTHONPATH=tools/wem python3 -m wem --config wem.json status --mihomo-fixture fixture.json --json
PYTHONPATH=tools/wem python3 -m wem status --config wem.json --mihomo-fixture fixture.json \
  --scout-json scout.json --scout-version 0.19.0 --scout-observed-at 2026-12-26T00:00:00+00:00
```

`--config` and `--json` may be placed before or after the leaf subcommand (`wem --config X status --json` and `wem status --config X --json` both work). `--scout-json` and `--scout-stream-json` are repeatable. `--mihomo-fixture` is a synthetic fixture file; no live Mihomo API is contacted.

Exit codes:

- `0` — command success / overall `HEALTHY`;
- `1` — unexpected internal error (sanitized, no traceback);
- `2` — usage, configuration, or fixture input error (including unsupported `mihomo.mode=http`);
- `3` — status report produced with overall `SUSPECT`, `DEGRADED`, or `UNKNOWN`;
- `4` — status report produced with overall `FAILED`.

## Synthetic configuration example

All values are synthetic (`.invalid` hosts are placeholders):

```json
{
  "schema_version": 1,
  "mihomo": {
    "mode": "mock",
    "api_base": "http://127.0.0.1:9090",
    "secret_ref": {"type": "file", "path": "/etc/wem/mihomo.secret"},
    "api_timeout_ms": 2000,
    "expected_version": "v1.19.36"
  },
  "scout": {"required_schema_version": 1, "expected_version": "0.19.0", "tun_ping_count": 10},
  "allowlist": [
    {"name": "WARP-WG-SYNTH-1", "transport": "wireguard", "path_kind": "direct"}
  ],
  "health_policy": {
    "targets": [
      {"url": "https://example.invalid/204", "expected_status": [204]},
      {"url": "https://example.invalid/status", "expected_status": [200, 204]}
    ],
    "repeats": 3,
    "request_timeout_ms": 3000,
    "failed_confirmations": 3,
    "degraded_loss_pct": 5,
    "freshness_max_age_s": 21600
  },
  "mass_guard": {"min_managed_proxies": 2, "min_affected_proxies": 2}
}
```

Important config rules: unknown fields, duplicate JSON keys, `NaN`/`Infinity`, booleans-as-integers, credentials in URLs, and plaintext secrets are rejected. `mihomo.mode` must be `mock`; `http` is rejected with exit 2 before any network or secret read. `secret_ref` is validated as a file reference only and is not read in mock mode.

## Health interpretation (summary)

- Only `transport=wireguard` with `path_kind=direct` (without `amnezia-wg-option`) can receive `HEALTHY`/`FAILED` in MVP-1. Nested (`dialer-proxy`), DIRECT-AWG (`amnezia-wg-option`, reason `DIRECT_AWG_REQUIRES_QUALIFICATION`) and MASQUE entries are observation-only `UNKNOWN`.
- `UNKNOWN` is never `FAILED`; missing data/absence is not a negative measurement.
- Scout `working` is not automatically `HEALTHY`; active mock evidence is required for `HEALTHY`.
- `HEALTHY` requires all configured mock active attempts to pass with a proxy snapshot `alive=true`, fresh valid data, no negative Scout signal, and no active mass guard.
- External ICMP (`ping_ms`) is never proof of tunnel health; in-tunnel loss/torn/latency and active probes drive classification.
- A stale positive Scout report cannot override a newer confirmed negative; duplicates are collapsed and never double-count sample evidence.
- 5% loss at `tun_ping_count=10` is reported as `THRESHOLD_STATISTICALLY_UNRESOLVED`; no statistical confidence is claimed without adequate samples.
- Mass guard G1–G5 makes overall state `UNKNOWN`, downgrades affected negative direct-proxy verdicts to `UNKNOWN` (preserving `evidence_state` and guard reasons), and keeps `automatic_changes_allowed=false`. Guard is diagnostic only.

Normative contracts for this implementation are the accepted WEM-02A documents (`MVP1-SPEC.md`, `HEALTH-CONTRACT.md`, `API-CONTRACT.md`, `TEST-MATRIX.md`). WEM-04A architecture and regression records are in [docs/architecture-amendments.md](docs/architecture-amendments.md), [docs/fleet-compatibility.md](docs/fleet-compatibility.md), [docs/regression-backlog.md](docs/regression-backlog.md) and [docs/roadmap.md](docs/roadmap.md).

## Safety and limitations

- **Mock-only**: no real Mihomo API, no real Scout execution, no network/socket/subprocess calls in the WEM package.
- No secret file reading in mock mode; no secrets/account data/Authorization headers in output or logs.
- No Mihomo configuration parsing/editing, backup, reload, or automatic replacement in MVP-1.
- No daemon, GUI, SQLite, plugins, updater, or YAML parser.
- `HEALTHY` in MVP-1 means only that the synthetic/mock contract was satisfied; it is **not** production qualification.

## Tests

Run from the repository root with Python 3.8+:

```bash
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=tools/wem python3 -m unittest discover -s tools/wem/tests -v
```

Fixtures and tests are synthetic only (RFC 5737 addresses and `.invalid` hosts). Real owner reports/endpoints are never included.

WEM-04A added extended regressions (R01–R23 diagnostic-core coverage, negative input validation) in `tests/test_regression_wem04.py`; current total including original 64 tests is 83, all PASS on Python 3.8.13. Missing timestamps map to `FRESHNESS_UNKNOWN`; future timestamps beyond 60 s skew map to `FRESHNESS_INVALID`; nanosecond ISO8601 fractions are accepted (truncated to microseconds on Python 3.8). `tun_ping_count=null` adds note `SAMPLE_SIZE_UNKNOWN`. Mihomo delay HTTP 404 is per-proxy `UNKNOWN` (`PROXY_NOT_FOUND`) without global `MIHOMO_API_ERROR` guard. Real monitoring, history storage, maintenance and production qualification are future stages only.
