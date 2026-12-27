# WEM M4-05 qualification and owner deployment notes

Status: `READY_FOR_INDEPENDENT_ACCEPTANCE`; `PRODUCTION_QUALIFIED=false`;
`PRODUCTION_AUTOMATIC_CHANGES_ALLOWED=false`. Production SSH, VPS changes, Mihomo reload,
endpoint replacement, push/PR/merge and `AUTO_MAINTENANCE` were not performed.

## A. StateDirectory finding

The EE VPS isolated Q1 reproduced `CONFIG_EXTERNAL_OWNER` because systemd `StateDirectory=`
recursively reset ownership of its contents to `User=/Group=` (`root` -> `wem`). The
canonical broker unit therefore has **no `StateDirectory=`**; it uses
`ReadWritePaths=/etc/mihomo /var/lib/wem-broker`. The installer pre-creates
`/var/lib/wem-broker` as `root:root 0700`; the broker creates and verifies
`/var/lib/wem-broker/backups` (`root:root 0700`) and backup files (`root:root 0600`).
`load_backup` now rejects wrong owner/group/mode with `ROLLBACK_BACKUP_METADATA`.

OWNER update commands (after explicit GO; read-only for production until then):

```bash
sudo systemctl stop wem-config-broker.service wem-maintenance.timer
sudo install -d -o root -g root -m 0700 /var/lib/wem-broker
sudo chown -R root:root /var/lib/wem-broker   # only broker state tree; preserve backups
# replace /opt/wem and systemd/wem-config-broker.service, remove any StateDirectory= drop-in
sudo systemctl daemon-reload
sudo systemctl start wem-config-broker.service
sudo stat -c '%U:%G %a %n' /var/lib/wem-broker /var/lib/wem-broker/backups 2>/dev/null || true
```

Expected first backup: backups dir `root:root 0700`, file `root:root 0600`; broker restart
must preserve both. Full host lab probe: `evidence/state-directory-probe.json`.

## B. Independent regression / timeout investigation

- Host Python 3.8.13: whole suite **204/204 OK** (host PyYAML; PyYAML 6.0.1 pure also
  **204/204 OK**; `ResourceWarning` as error **204/204 OK**).
- Python 3.12.16 standalone + PyYAML 6.0.1 pure: **204/204 OK**; bounded **204/204 PASS**.
- Python 3.13.18 standalone + PyYAML 6.0.1 pure: **204/204 OK**; bounded **204/204 PASS**
  (0 timeouts, 0 orphans, total 28.886 s, slowest 1.197 s).
- Existing 199 tests are preserved; 5 new `test_mvp4_m4_05.py` tests cover StateDirectory,
  pre-created root state, backup dir/file metadata and wrong mode/owner rejection.
- ChatGPT Python 3.13.5 TIMEOUT was not reproduced locally; no single test hangs here.
  Contributing risks addressed previously remain: generated scouts use `sys.executable`,
  loopback servers set `daemon_threads=True`/`block_on_close=False`, and the bounded runner
  enforces per-test timeout and orphan-process-group checks. Use `scripts/run_bounded_tests.py`
  where a global timeout can expire under shared/emulated CPU.

## C. Automatic-repair qualification

Real Mihomo v1.19.36 loopback lab (7/7 PASS): commit, rollback after reload, interrupted
crash recovery, external edit blocked, full chain commit/rollback, broker full chain
commit; all scenarios verify routes unchanged and no secret in report/journal. Positive
chain covers confirmed failure -> Scout -> candidate verification -> broker backup ->
endpoint-only apply -> Mihomo reload -> functional verification -> commit/rollback ->
generation update -> cooldown. Broker backup observed in configured directory with mode
0600 (`broker_full_chain_commit`).

Negative coverage (unit/integration suite, 204/204 PASS):
- Scout fail / no suitable candidate: `test_mvp3_maintenance.py::test_T09_T15_scout_pass_not_proof_no_suitable_candidate`,
  `test_mvp4_transaction.py` validation/unavailable paths.
- Massive degradation / common guard: `test_mvp3_maintenance.py::test_T07_common_failure_guard_blocks_plan`,
  `test_mvp4_transaction.py::test_gates_common_failure_unknown_recovering_healthy_and_cooldown`.
- Healthy endpoint: `test_gates_common_failure_unknown_recovering_healthy_and_cooldown`.
- Functional verification failure -> rollback: Mihomo lab `rollback_after_reload` and
  `full_chain_rollback`.
- External writer: Mihomo lab `external_modification` and transaction tests.
- Restart/crash during transaction: Mihomo lab `interrupted_recovery` and
  `test_crash_at_each_critical_stage_and_recovery`.
- Broker unavailable: broker client errors and transaction tests; lab EE-3 guard rejects
  non-managed targets with `BROKER_TARGET_MISMATCH`.
- Rollback error: `test_failed_rollback_blocks_manual_recovery` (manual recovery block).
- Backup preservation: StateDirectory probe + broker full chain backup checks.

**Transport limitation:** the lab proves a UDP WireGuard handshake packet is emitted to
the candidate endpoint and Mihomo reloads the config, not end-to-end WARP payload traffic
(no real peer/keys). `PRODUCTION_QUALIFIED=false`.

## D/E. Delivery

Integration candidate is based on remote `saymer-alt/vps-gateway-bootstrap` main
`cbdda9dc6275a70df9fe82abd35aa52f4b703c57` (ancestor confirmed; changes confined to
`tools/wem/`). No push/PR/merge/tag was performed. See workspace `INTEGRATION_READINESS_REPORT.md`,
`CHECKPOINT.json`, `FINDINGS.md`, `KB_RECORD_DRAFT.md`, evidence manifest and MANIFEST.csv.
