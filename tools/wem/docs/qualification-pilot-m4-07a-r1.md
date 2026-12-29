# WEM-M4-07A-R1 — Scout qualification correction (MVP-4 maintenance)

Build identifier: `wem-0.4.0-mvp4-m4-07a-r1` (package/build identifier; Python
`__version__` remains `0.4.0-mvp4`).

This is a maintenance correction within MVP-4. It does not start MVP-5,
`WEM-M4-07B`, or the F01–F12 backlog. Production qualification remains false,
automatic maintenance remains disabled, and the production EE installation is not
touched by this package build.

## What changed

### 1. Evidence-based WarpScout v0.19.0 exit handling

WarpScout v0.19.0 `scan -json` writes a complete schema-v1 result before exiting 1
when the scan completed with no working endpoints (`main.go:183-190`), while other
exit-1 paths (missing/corrupt account, phase/network error, invalid/incomplete output)
write no complete result. WEM now:

- accepts an exit-0 valid result as before;
- accepts exit 1 only when the bounded, non-timed-out, non-orphaned subprocess produced
  a complete schema-v1 empty result with expected `total` (1 for single-target
  verification; exact target count for explicit-target discovery);
- keeps invalid JSON, incomplete reports, account/process failures, phase errors,
  timeouts, non-zero other than 1, and orphan cleanup as unavailable/`UNKNOWN`;
- never classifies an ambiguous exit 1 as a confirmed endpoint failure.

The authoritative verification is in `SCOUT_EXIT_CONTRACT.md` and
`SCAN_BUDGET_CONTRACT.md` in the acceptance package.

### 2. Self-replacement prevention

Before candidate verification and plan selection, the current effective endpoint is
compared canonically as IP+port and excluded. This applies to newly discovered and
cached candidates. Rejected candidates carry the stable reason `CURRENT_ENDPOINT`.
The same IP on a different port remains eligible. The existing transaction-layer
`ENDPOINT_UNCHANGED` guard is preserved. A pool containing only the current endpoint
produces safe `NO_ACTION` in the diagnostic path (and a non-applicable plan in the
maintenance path).

### 3. Isolated `wem scout qualify` diagnostic CLI

New command:

```bash
wem scout qualify --config QUALIFICATION_CONFIG --json \
  [--production-config PRODUCTION_CONFIG] [--scout-executable /path/to/warpscout]
```

It requires a separate schema-v2 qualification configuration with:

- `mihomo.mode="mock"` and `mihomo.secret_ref.type="none"`;
- `maintenance.mode="DRY_RUN"`, `auto_maintenance_enabled=false`;
- no `transaction` section (rejects broker/YAML/apply compatibility risk);
- a separate `instance_id`, dedicated storage directory (0700), and new DB/lock paths;
- no symlinks, no existing DB/lock files, no production-path collisions;
- an explicit `qualification` section with target list and small limits.

Behavior:

- explicitly `QUALIFICATION_ONLY`; always returns `plan_apply_allowed=false`,
  `automatic_changes_allowed=false`, `production_qualified=false`;
- reuses existing Scout runner, verification and candidate ranking helpers;
- writes only the isolated qualification SQLite DB/lock (run, candidates, active
  verifications); no `maintenance_state`, no generation records, no transactions;
- never connects to the broker, writes Mihomo YAML, reloads Mihomo, applies or rolls
  back a transaction, changes systemd timers, or modifies production thresholds/history;
- outputs `NO_ACTION` when no candidate is suitable or only the current endpoint was
  found, and `BLOCKED` when a limit/timeout/discovery error fails closed.

Schema addition: optional top-level `qualification` object in schema v2. Existing
schema v1/v2 configs without it remain valid and unchanged.

### 4. Bounded discovery and verification

The qualification path enforces explicit limits for target addresses, ports, total
Scout subprocess invocations, candidate pool, verification candidates, repeats,
per-request timeout, process timeout and total cycle budget. Discovery uses documented
WarpScout options only: an explicit comma-separated `-target` IPv4 list plus pinned
`-port`. No unsupported WarpScout flags are invented. Returned candidate truncation is
separate from the scan target/request boundary. All limits fail closed.

## Compatibility with the current EE installation

- Python 3.8+ and `PyYAML>=5.4` remain the runtime requirements.
- Existing CLI commands and schema v1/v2 configs remain compatible; `wem version`
  still prints `0.4.0-mvp4` (single source `wem/__init__.py`).
- Current EE systemd units, broker socket, production DB paths and daily timer are
  unchanged. The standalone package includes the same systemd templates and broker
  launcher; no unit change is required for this correction.
- Owner preflight/qualification/postcheck scripts and upgrade procedure are included
  in the acceptance package. Dependency checks must run before stopping services.

## Not done here

- No production VPS access, no production scans, no Mihomo/broker/config changes, no
  push/merge/release, no `WEM-M4-07B`, no unrelated backlog work.
- Production qualification remains false; owner execution and independent acceptance
  are still required.
