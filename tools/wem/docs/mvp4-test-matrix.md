# WEM MVP-4 Test Matrix (synthetic/loopback/temp DB only)

All 154 existing MVP-1..MVP-3 regression tests are preserved (version/schema
assertions updated to `0.4.0-mvp4` / schema 3). 23 new tests were added
(`tests/test_mvp4_yaml.py`, `tests/test_mvp4_transaction.py`, helpers in
`tests/helpers_m4.py`). Total: **177 tests OK on Python 3.8.13**.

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

Environment: Python 3.8.13, host `MT-03122437AA`, user `leaderpc`, synthetic loopback
servers on `127.0.0.1:0`, temporary SQLite and YAML files only. Real Mihomo
v1.19.36 binary was not present on the host; real Mihomo lab is `NOT_TESTED`.
