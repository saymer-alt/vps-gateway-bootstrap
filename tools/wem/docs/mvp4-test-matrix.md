# WEM MVP-4 Test Matrix (synthetic/loopback/temp DB only)

All 154 existing MVP-1..MVP-3 regression tests are preserved (version/schema
assertions updated to `0.4.0-mvp4` / schema 3). 23 new tests were added at M4-01
(`tests/test_mvp4_yaml.py`, `tests/test_mvp4_transaction.py`, helpers in
`tests/helpers_m4.py`); 12 more were added at WEM-M4-03 (`tests/test_mvp4_m4_03.py`);
10 more at WEM-M4-04 (`tests/test_mvp4_m4_04.py`).
Total in M4-04: **199 tests OK on Python 3.8.13** (M4-02 baseline 177, M4-03 189).

| Requirement | Test(s) |
|---|---|
| Successful transaction + backup + post-check + generation history + cooldown | `test_mvp4_transaction.TransactionTests.test_successful_transaction_commit_backup_generation_and_cooldown` |
| Validation failure | `test_mvp4_transaction...test_validation_failure_blocks_without_changes`; `test_mvp4_yaml...test_unsupported_yaml_fails_closed`; `test_patch_changes_only_server_and_port_preserving_invariants` |
| Unexpected YAML change / concurrent external edit | `test_mvp4_transaction...test_unexpected_yaml_change_and_concurrent_external_edit_blocked`; `test_mvp4_yaml...test_file_adapter_safety_symlink_owner_permissions_generated`; `test_backup_write_external_change_and_restore` |
| API timeout | `test_mvp4_transaction...test_api_timeout_rolls_back` |
| HTTP 204 without actual application | `test_mvp4_transaction...test_http_204_without_actual_application_rolls_back` |
| Failed functional verification + successful rollback | `test_mvp4_transaction...test_functional_failure_rollback_success_exact_file_and_no_generation_advance` |
| Failed rollback → BLOCKED_MANUAL_RECOVERY and subsequent block | `test_mvp4_transaction...test_failed_rollback_blocks_manual_recovery` |
| Crash at every critical stage | `test_mvp4_transaction...test_crash_at_each_critical_stage_and_recovery` (after_prepared, after_backup, before_apply_write, after_apply_write, after_applied, before_verify, after_reload_request, after_verification, after_commit, before_rollback_restore, after_rollback) |
| Re-run after interrupted transaction | `test_mvp4_transaction...test_rerun_after_interrupted_transaction_recovers`; crash matrix |
| Generation history preservation | success test; rollback test (no advance); crash matrix recovery; migration test |
| DRY_RUN no config changes | `test_mvp4_transaction...test_dry_run_no_configuration_changes` (lib + CLI) |
| Common failure, UNKNOWN, RECOVERING, HEALTHY, cooldown gates | `test_mvp4_transaction...test_gates_common_failure_unknown_recovering_healthy_and_cooldown` |
| One replacement per 24h | `test_mvp4_transaction...test_daily_replacement_limit` |
| SQLite migration | `test_mvp4_transaction...test_sqlite_migration_v2_to_v3_preserves_history`; existing `test_mvp3_maintenance...test_C06_migration_v1_to_v2_preserves_history` (now v1→v3); `test_mvp2_history_storage...test_T16...`; `test_mvp2_transport...test_T32...` |
| Monitor/Maintenance concurrency | `test_mvp4_transaction...test_monitor_not_blocked_by_slow_maintenance_verification` |
| Four-instance isolation | `test_mvp4_transaction...test_four_instance_isolation` |
| Secret redaction | `test_mvp4_transaction...test_secret_redaction_report_journal_and_api_secret`; success test asserts no sentinels in report/journal |
| YAML safety: anchors, aliases, duplicate keys, merge, custom tags, multi-doc, block scalars, symlink, external owner, generated config, AWG/dialer, unsupported shapes | `test_mvp4_yaml...test_unsupported_yaml_fails_closed`, `test_file_adapter_safety_symlink_owner_permissions_generated`, `test_yaml_dependency_missing_fails_closed` |
| Config authorization/target validation | `test_mvp4_transaction...test_config_authorization_and_target_validation` |
| Active vs passive client path allowlist | `test_mvp4_transaction...test_active_client_path_allowlist_and_passive_isolation`; existing `test_mvp2_transport...test_T26/T27`; `test_safety` updated for YAML allowlist |
| Existing 154 regression tests | `tests/` full suite (`test_cli`, `test_config`, `test_health`, `test_scout`, `test_safety`, `test_regression_wem04`, `test_mvp2_*`, `test_mvp3_*`) |

Environment (WEM-M4-01): Python 3.8.13, host `MT-03122437AA`, user `leaderpc`, synthetic
loopback servers on `127.0.0.1:0`, temporary SQLite and YAML files only. At M4-01 the real
Mihomo v1.19.36 binary was not present on the host (`NOT_TESTED`).

## WEM-M4-02 integration qualification (added)

| Item | Evidence / check |
|---|---|
| Bounded regression / timeout / orphan investigation | Whole suite `timeout 30s` + `timeout 60s` 177/177 OK; bounded per-test runner `scripts/run_bounded_tests.py`: 177/177 PASS, 0 timeout, 0 orphan groups, slowest ~1.22 s; `ps` scan NO_ORPHANS; test scripts use `sys.executable`, test HTTP servers `block_on_close=False`; `deployment-contract.md` |
| Python 3.8 / Python 3.12 | Python 3.8.13 full suite 177/177; Python 3.12 interpreter absent — `NOT_TESTED` |
| PyYAML Ubuntu 24.04 compatibility | Host 5.4.1 177/177; PyYAML 6.0.1 pure-Python lab sources `PYTHONPATH` 177/177; `python3-yaml` 6.0.1-2build2 confirmed on packages.ubuntu.com/noble; no global pip/`--break-system-packages` |
| Real Mihomo v1.19.36 lab (loopback only, non-root, routes unchanged) | Official GitHub asset SHA256 `05b3d60c...0ffcf` verified, binary SHA256 `63e07c9b...beff9`, commit `d3dadabf...7cd0`; candidate `mihomo -t` PASS / invalid FAIL; real `PUT /configs` 204; readback; endpoint-only semantic diff (`proxies[0].port` when server unchanged); functional handshake verification; rollback + rollback reload 204 + handshake original A; interrupted recovery + reload original A; external modification blocked `CONFIG_CHANGED_EXTERNALLY`; `/proc/net/route` and `/proc/net/ipv6_route` unchanged (lab log `mihomo-wem-lab.log`) |
| MVP-3 → MVP-4 compatibility | `test_mvp3_maintenance` DRY_RUN active diagnostics preserved; transaction DRY_RUN test asserts Scout activity while Mihomo API requests are zero and config unchanged; transaction contract documents Maintenance DRY_RUN vs Transaction DRY_RUN; SQLite schema 2→3 migration enhanced to preserve all operational tables and verified on standalone synthetic schema-2 copy |
| Standalone pilot package | `wem-0.4.0-mvp4.tar.gz`: deterministic double build, 52 files; upgrade guide, dependency installation, SQLite backup/migration, config validation, MONITOR_ONLY default, maintenance DRY_RUN, systemd templates, rollback section; upgrade test on synthetic schema-2 copy verified version 3, quick_check ok, all counts/history preserved, maintenance DRY_RUN runs, MVP-3 rollback release SHA matches and schema-2 restored DB opens in MVP-3 |
| Upstream network incident backlog | `docs/regression-backlog.md` adds `POSSIBLE_UPSTREAM_NETWORK_INCIDENT`, independent direct-network controls, endpoint-vs-shared-upstream separation; backlog only, no real IP/operational evidence |

## WEM-M4-03 production qualification preparation (added)

| Requirement | Test(s) / evidence |
|---|---|
| Privileged config broker: AF_UNIX peer uid, target match, preview, backup, CAS apply, restore allowed-current gate, path traversal / missing backup / external edit, no config/secrets in responses | `test_mvp4_m4_03.ConfigBrokerTests.test_preview_backup_apply_restore_cas_and_no_secrets`, `test_external_edit_cas_missing_backup_traversal_and_errors`, `test_peer_uid_is_enforced`, `test_broker_config_validation_and_adapter_status_mismatch`; `test_safety` asserts `config_broker.py` references AF_UNIX only (no AF_INET/AF_PACKET/http) |
| Broker adapter commit / rollback / crash recovery | `test_mvp4_m4_03...test_broker_auto_commit_rollback_and_recovery` |
| Full autonomous chain DETECTION → CONFIRMATION → DISCOVERY → QUALIFICATION → PLAN → APPLY → VERIFY → COMMIT | `test_mvp4_m4_03.FullChainTests.test_full_chain_detection_confirmation_discovery_qualification_plan_apply_verify_commit` (asserts scout call order, journal stages, active_verifications, candidate SUITABLE, generation advance) |
| Full chain rollback | `test_mvp4_m4_03...test_full_chain_rollback_restores_original_and_effective_endpoint` |
| Post-commit effective endpoint continuity + daily limit | `test_mvp4_m4_03...test_confirmation_after_commit_uses_new_endpoint_and_daily_limit_blocks` |
| AWG / DIALER observation-only (never planned/scanned) | `test_mvp4_m4_03...test_observation_only_profiles_are_never_planned_or_scanned` |
| Cycle time budget | `test_mvp4_m4_03...test_cycle_time_budget_stops_planning` |
| Config v4/broker example validation | `test_mvp4_m4_03...test_config_v4_example_and_validation` |
| Systemd units + broker launcher packaging | `test_mvp4_m4_03.M403PackagingTests`; updated `test_mvp3_maintenance.test_T21_dry_run_no_mutation_and_templates` |
| WARPScout v0.19.0 sandbox qualification | `lab/warpscout_qualification.py` → `evidence/warpscout-systemd-qualification.json` (official binary SHA-256, bwrap + empty caps + no TUN + families seccomp + NoNewPrivileges + read-only + account hash unchanged + bounded timeout/orphan cleanup; `MemoryDenyWriteExecute=yes` SIGSEGV finding) |
| Real Mihomo v1.19.36 full orchestration + broker lab | `lab/mihomo_wem_lab.py` 7 scenarios PASS (4 prior + full_chain_commit, full_chain_rollback, broker_full_chain_commit; handshake proof; routes unchanged) |
| Test environments | Python 3.8.13 full suite 189/189; bounded runner 189/189 PASS 0 timeouts/0 orphans; PyYAML 6.0.1 pure-Python 189/189; Python 3.12 absent `NOT_TESTED` |

## WEM-M4-04 production findings and atomic write hardening (added)

| Requirement | Test(s) / evidence |
|---|---|
| F01 broker socket ownership/readiness: stale socket replace, non-socket refusal, chown to member group succeeds, non-member group fails closed with cleanup, `sd_notify(READY=1)` | `test_mvp4_m4_04.BrokerStartupTests` |
| Real-kernel SupplementaryGroups/primary-group behavior with empty capabilities (`CapEff=CapBnd=0`, `NoNewPrivs=1`): socket chgrp to primary gid, file chgrp to root via supplementary group, failure without supplementary group, owner uid change denied | `lab/rights_supplementary_test.py` → `logs/rights-supplementary-test.log` |
| F02 metadata fail-closed: fchmod/fchown errors `CONFIG_METADATA_FAILED`, silent fchmod caught by fstat (`CONFIG_METADATA_MISMATCH`), no replace, temp cleanup | `test_mvp4_m4_04.AtomicWriteHardeningTests.test_fchmod_and_fchown_failure_fail_closed_and_cleanup` |
| F03 full write: short-write chunks succeed, zero write fails `CONFIG_WRITE_FAILED`, EINTR retried, temp size+SHA-256 verified | `test_short_write_zero_write_and_eintr`; `test_fsync_failure_fails_closed_and_cleans_temp` |
| F04 durability/CAS: fsync failure fail-closed, final CAS race before replace preserves external edit and cleans temp, restore final CAS race, backup metadata/fsync fail-closed and cleanup, post-replace dir-fsync error reported and transaction rolls back (not NO_CHANGE) | `test_final_cas_race_before_replace_preserves_external_edit`, `test_restore_final_cas_race_and_backup_fail_closed`, `test_post_replace_dir_fsync_error_is_reported_and_transaction_rolls_back` |
| F05 isolated broker qualification on synthetic YAML under real systemd user-manager sandbox and capability-free user namespace: backup/apply/restore, root:root 0600, CAS mismatch, short write, fchmod/fchown/fsync failures, cleanup, no extra changes, restart/recovery | `lab/broker_sandbox_qualification.py` + `lab/broker_qualification_workload.py` → `evidence/broker-sandbox-qualification.json`, `logs/broker-sandbox-systemd.log`, `logs/broker-sandbox-userns.log`; all checks PASS |
| Packaging regressions | `test_mvp4_m4_03.M403PackagingTests` updated for canonical broker unit (`Type=notify`, `Group=wem`, `SupplementaryGroups=root`, bounded restart) |
