"""WEM MVP-4 transactional endpoint replacement tests (synthetic loopback only)."""
import hashlib
import json
import os
import shutil
import sqlite3
import tempfile
import threading
import time
import unittest

import helpers as base_helpers
import helpers_m2 as h2
import helpers_m4 as h4
from wem import storage
from wem.config import ConfigError, load_config, validate_config_data
from wem.http_client import ActiveMaintenanceClient, PassiveClient
from wem.models import ApiError, CrashSimulated
from wem.monitor import run_monitor_once
from wem.transaction import recover_transactions, run_maintenance_transaction
from wem.yaml_config import parse_yaml_strict, semantic_diff

SEC = h4.SEC
BASE = h4.BASE


class TransactionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wem-m4-tx-")
        self.servers = []

    def tearDown(self):
        for server in self.servers:
            server.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _case(self, sub, mode="AUTO_MAINTENANCE", server_kwargs=None, yaml_text=None,
              maintenance=None, allowlist=None, api_timeout_ms=2000, secret_ref=None,
              seed=True, seed_kwargs=None, now_ns=None, instance_id="synthetic-instance"):
        tmpdir = os.path.join(self.tmp, sub)
        os.makedirs(tmpdir, 0o700)
        yaml_path = h4.write_yaml(tmpdir, text=yaml_text)
        kwargs = dict(server_kwargs or {})
        kwargs.setdefault("initial_sha", h4.file_sha(yaml_path))
        server = h4.ActiveMihomoServer(**kwargs)
        self.servers.append(server)
        cfg_dict = h4.make_auto_config(
            tmpdir, server.port, yaml_path, mode=mode, instance_id=instance_id,
            allowlist=allowlist, maintenance=maintenance, api_timeout_ms=api_timeout_ms,
            secret_ref=secret_ref)
        cfg_path = h4.write_config(tmpdir, cfg_dict)
        cfg = load_config(cfg_path)
        if seed:
            h4.seed_failed_proxy(cfg, now_ns or BASE, instance_id=instance_id, **(seed_kwargs or {}))
        return cfg, cfg_path, cfg_dict, server, yaml_path, tmpdir

    def _state(self, cfg, proxy="WG-A"):
        conn = storage.open_db(cfg.storage.db_path, readonly=True)
        try:
            return storage.fetch_maintenance_state(conn, cfg.instance_id, proxy)
        finally:
            storage.close_db(conn)

    def _assert_no_secrets(self, obj, sentinels=None):
        text = json.dumps(obj, sort_keys=True)
        for sentinel in (sentinels or h4.SENTINELS):
            self.assertNotIn(sentinel, text)

    # 1. Successful transaction, backup, verification, generation history, cooldown.
    def test_successful_transaction_commit_backup_generation_and_cooldown(self):
        cfg, _p, _d, server, yaml_path, _tmp = self._case(
            "success", seed_kwargs={"with_old_generation": True, "endpoint": "198.51.100.10:2409"})
        original_bytes = h4.read_bytes(yaml_path)
        original_text = original_bytes.decode("utf-8")
        original_sha = hashlib.sha256(original_bytes).hexdigest()
        r = run_maintenance_transaction(cfg, now_ns=BASE)
        self.assertEqual(r["outcome"], "COMMITTED", r)
        self.assertEqual(r["exit_code"], 0)
        self.assertEqual(r["version"], "0.4.0-mvp4")
        self.assertTrue(r["automatic_changes_allowed"])
        self.assertFalse(r["plan_apply_allowed"])
        self.assertFalse(r["production_qualified"])
        new_text = h4.read_text(yaml_path)
        _r1, d1 = parse_yaml_strict(original_text)
        _r2, d2 = parse_yaml_strict(new_text)
        self.assertEqual(set(semantic_diff(d1, d2)), {("proxies", 0, "server"), ("proxies", 0, "port")})
        self.assertEqual(d2["proxies"][0]["server"], "198.51.100.10")
        self.assertEqual(d2["proxies"][0]["port"], 2409)
        self.assertEqual(os.stat(yaml_path).st_mode & 0o777, 0o640)
        self.assertIn("SYNTH-PRIVATE-KEY-SENTINEL-WEM-M4", new_text)
        self.assertIn("REJECT", new_text)
        j = h4.read_transactions(cfg)
        self.assertEqual(len(j["transactions"]), 1)
        tx = j["transactions"][0]
        self.assertEqual(tx["stage"], "COMMITTED")
        self.assertEqual(tx["outcome"], "COMMITTED")
        self.assertEqual(tx["backup_sha256"], original_sha)
        self.assertTrue(os.path.isfile(tx["backup_path"]))
        self.assertEqual(os.stat(tx["backup_path"]).st_mode & 0o777, 0o600)
        stages = [e["stage"] for e in j["events"]]
        for expected in ("PREPARED", "BACKUP_CREATED", "APPLY_REQUESTED", "APPLIED",
                         "VERIFYING", "RELOAD_ACK", "FUNCTIONAL_VERIFIED", "COMMITTED"):
            self.assertIn(expected, stages)
        self.assertTrue(any(q["method"] == "PUT" and q["path"] == "/configs" for q in server.requests))
        self.assertTrue(any("/proxies/WG-A/delay" in q["path"] for q in server.requests))
        self.assertEqual(server.reload_bodies[-1]["path"], yaml_path)
        # Generation history preserved; old active generation closed, new boundary created.
        gens = j["generations"]
        self.assertGreaterEqual(len(gens), 3)
        g0 = [g for g in gens if g["generation_id"] == "g0"][0]
        self.assertEqual(g0["active"], 0)
        active = [g for g in gens if g["active"] == 1]
        self.assertEqual(len(active), 1)
        self.assertEqual(active[0]["generation_id"], "g1")
        self.assertEqual(active[0]["boundary_cutoff_ns"], BASE)
        closed_g1 = [g for g in gens if g["generation_id"] == "g1" and g["active"] == 0]
        self.assertTrue(closed_g1)
        self.assertEqual(closed_g1[-1]["ended_at_ns"], BASE)
        self.assertTrue(any(o["obs_key"].startswith("old-gen-obs") for o in j["observations"]))
        st = self._state(cfg)
        self.assertEqual(st["state"], "COOLDOWN")
        self.assertEqual(st["cooldown_until_ns"], BASE + 600 * SEC)
        self._assert_no_secrets(r)
        self._assert_no_secrets(j)

    # 2. Transaction DRY_RUN makes no config changes and no Mihomo API calls;
    #    permitted active Scout diagnostics remain active (MVP-3 compatibility).
    def test_dry_run_no_configuration_changes(self):
        cfg, cfg_path, _d, server, yaml_path, tmpdir = self._case("dryrun", mode="DRY_RUN")
        before = h4.file_sha(yaml_path)
        before_text = h4.read_text(yaml_path)
        r = run_maintenance_transaction(cfg, now_ns=BASE)
        self.assertEqual(r["outcome"], "DRY_RUN_VALIDATED", r)
        self.assertEqual(r["exit_code"], 0)
        self.assertFalse(r["automatic_changes_allowed"])
        self.assertFalse(r["production_qualified"])
        self.assertEqual(h4.file_sha(yaml_path), before)
        self.assertEqual(h4.read_text(yaml_path), before_text)
        self.assertFalse(os.path.exists(os.path.join(tmpdir, "backups")))
        self.assertEqual(server.requests, [])
        # MVP-3 compatibility: active WARPScout/Scout diagnostics used by planning are
        # permitted in DRY_RUN; only Mihomo configuration/API application is excluded.
        scout_calls = os.path.join(tmpdir, "scout.calls")
        self.assertTrue(os.path.isfile(scout_calls))
        self.assertGreaterEqual(len(h4.read_text(scout_calls).strip().splitlines()), 1)
        j = h4.read_transactions(cfg)
        self.assertEqual(len(j["transactions"]), 1)
        self.assertEqual(j["transactions"][0]["stage"], "DRY_RUN_VALIDATED")
        self.assertEqual(j["transactions"][0]["outcome"], "DRY_RUN")
        self.assertIsNone(j["transactions"][0]["backup_path"])
        self.assertEqual(j["blocks"], [])
        self.assertIn("diff_paths", r["transaction"])
        # CLI smoke with fresh real-time seed so the candidate/evidence are current.
        now = time.time_ns()
        cfg2, cfg_path2, _d2, _s2, yaml2, _t2 = self._case(
            "dryrun-cli", mode="DRY_RUN", now_ns=now)
        before2 = h4.file_sha(yaml2)
        code, out, err = base_helpers.run_cli(["maintenance", "run", "--config", cfg_path2, "--json"])
        self.assertEqual(code, 0, err)
        parsed = json.loads(out)
        self.assertEqual(parsed["outcome"], "DRY_RUN_VALIDATED")
        self.assertFalse(parsed["automatic_changes_allowed"])
        self.assertEqual(h4.file_sha(yaml2), before2)
        code_h, out_h, err_h = base_helpers.run_cli(["maintenance", "run", "--config", cfg_path2])
        self.assertIn(code_h, (0, 3), err_h)
        self.assertIn("NOT PRODUCTION QUALIFIED", out_h)

    # 3. Validation failure (candidate endpoint invalid and YAML target field missing).
    def test_validation_failure_blocks_without_changes(self):
        cfg, _p, _d, _s, yaml_path, _t = self._case(
            "invalid-endpoint", seed_kwargs={"endpoint": "bad"})
        before = h4.file_sha(yaml_path)
        r = run_maintenance_transaction(cfg, now_ns=BASE)
        self.assertEqual(r["outcome"], "BLOCKED")
        self.assertIn("CANDIDATE_ENDPOINT_INVALID", r["transaction"]["reason_codes"])
        self.assertEqual(h4.file_sha(yaml_path), before)
        self.assertEqual(h4.read_transactions(cfg)["transactions"], [])

        bad_yaml = h4.make_yaml_text().replace("    port: 2408\n", "", 1)
        cfg2, _p2, _d2, _s2, yaml2, _t2 = self._case("yaml-invalid", yaml_text=bad_yaml)
        before2 = h4.file_sha(yaml2)
        r2 = run_maintenance_transaction(cfg2, now_ns=BASE)
        self.assertEqual(r2["outcome"], "BLOCKED")
        self.assertIn("YAML_TARGET_FIELD_MISSING", r2["transaction"]["reason_codes"])
        self.assertEqual(h4.file_sha(yaml2), before2)
        self.assertEqual(h4.read_transactions(cfg2)["transactions"], [])

    # 4. Unexpected YAML change and concurrent external configuration edit fail closed.
    def test_unexpected_yaml_change_and_concurrent_external_edit_blocked(self):
        cfg, _p, _d, _s, yaml_path, tmpdir = self._case("unexpected-yaml")
        external_bad = h4.make_yaml_text() + "mixed-port: 7890\n"

        def hook_bad(name):
            if name == "before_apply_write":
                h4.write_yaml(tmpdir, text=external_bad)

        r = run_maintenance_transaction(cfg, now_ns=BASE, crash_hook=hook_bad)
        self.assertEqual(r["outcome"], "BLOCKED")
        self.assertIn("YAML_DUPLICATE_KEY", r["transaction"]["reason_codes"])
        self.assertEqual(h4.read_text(yaml_path), external_bad)
        tx = h4.read_transactions(cfg)["transactions"][-1]
        self.assertEqual(tx["stage"], "ABORTED")

        cfg2, _p2, _d2, _s2, yaml2, tmpdir2 = self._case("concurrent-edit")
        external_good = h4.make_yaml_text(server="203.0.113.77")

        def hook_concurrent(name):
            if name == "after_backup":
                def writer():
                    h4.write_yaml(tmpdir2, text=external_good)
                th = threading.Thread(target=writer)
                th.start()
                th.join()

        r2 = run_maintenance_transaction(cfg2, now_ns=BASE, crash_hook=hook_concurrent)
        self.assertEqual(r2["outcome"], "BLOCKED")
        self.assertIn("CONFIG_CHANGED_EXTERNALLY", r2["transaction"]["reason_codes"])
        self.assertEqual(h4.read_text(yaml2), external_good)
        j2 = h4.read_transactions(cfg2)
        self.assertEqual(j2["transactions"][-1]["stage"], "ABORTED")
        self.assertFalse(any(e["stage"] == "ROLLED_BACK" for e in j2["events"]))

    # 5. API timeout during reload rolls back.
    def test_api_timeout_rolls_back(self):
        cfg, _p, _d, _s, yaml_path, _t = self._case(
            "api-timeout", server_kwargs={"reload_delay_s": 0.6}, api_timeout_ms=200)
        before = h4.file_sha(yaml_path)
        r = run_maintenance_transaction(cfg, now_ns=BASE)
        self.assertEqual(r["outcome"], "ROLLED_BACK", r)
        self.assertIn("API_TIMEOUT", r["transaction"]["reason_codes"])
        self.assertEqual(h4.file_sha(yaml_path), before)
        j = h4.read_transactions(cfg)
        tx = j["transactions"][-1]
        self.assertEqual(tx["stage"], "ROLLED_BACK")
        self.assertEqual(tx["rollback_result"], "OK")
        self.assertTrue(os.path.isfile(tx["backup_path"]))
        self.assertEqual(self._state(cfg)["state"], "COOLDOWN")

    # 6. HTTP 204 acknowledgement without actual application is not proof.
    def test_http_204_without_actual_application_rolls_back(self):
        cfg, _p, _d, _s, yaml_path, _t = self._case(
            "http204", server_kwargs={"apply_on_reload": False, "require_reload": True})
        before_bytes = h4.read_bytes(yaml_path)
        r = run_maintenance_transaction(cfg, now_ns=BASE)
        self.assertEqual(r["outcome"], "ROLLED_BACK", r)
        self.assertIn("FUNCTIONAL_PROBE_FAILED", r["transaction"]["reason_codes"])
        self.assertEqual(r["transaction"]["reload_ack_status"], 204)
        self.assertEqual(h4.read_bytes(yaml_path), before_bytes)
        j = h4.read_transactions(cfg)
        ack_events = [e for e in j["events"] if e["stage"] == "RELOAD_ACK"]
        self.assertTrue(ack_events)
        self.assertIn("204", ack_events[0]["detail_redacted"])
        self.assertEqual(j["transactions"][-1]["stage"], "ROLLED_BACK")

    # 7. Failed functional verification + successful rollback exact restoration; no generation advance.
    def test_functional_failure_rollback_success_exact_file_and_no_generation_advance(self):
        cfg, _p, _d, server, yaml_path, _t = self._case(
            "functional-fail", server_kwargs={"functional_mode": "fail"})
        before_bytes = h4.read_bytes(yaml_path)
        before_sha = hashlib.sha256(before_bytes).hexdigest()
        gens_before = len(h4.read_transactions(cfg)["generations"])
        r = run_maintenance_transaction(cfg, now_ns=BASE)
        self.assertEqual(r["outcome"], "ROLLED_BACK", r)
        self.assertEqual(r["exit_code"], 3)
        self.assertIn("FUNCTIONAL_PROBE_FAILED", r["transaction"]["reason_codes"])
        self.assertEqual(h4.read_bytes(yaml_path), before_bytes)
        self.assertEqual(h4.file_sha(yaml_path), before_sha)
        self.assertEqual(os.stat(yaml_path).st_mode & 0o777, 0o640)
        j = h4.read_transactions(cfg)
        self.assertEqual(len(j["generations"]), gens_before)
        tx = j["transactions"][-1]
        self.assertEqual(tx["stage"], "ROLLED_BACK")
        self.assertEqual(tx["rollback_result"], "OK")
        self.assertEqual(r["transaction"]["rollback_reload_ack_status"], 204)
        self.assertIn("ROLLBACK_RELOAD_ACK", [e["stage"] for e in j["events"]])
        self.assertGreaterEqual(sum(1 for q in server.requests if q["method"] == "PUT" and q["path"] == "/configs"), 2)
        self.assertEqual(os.stat(tx["backup_path"]).st_mode & 0o777, 0o600)
        self.assertEqual(self._state(cfg)["state"], "COOLDOWN")

    # 8. Failed rollback -> BLOCKED_MANUAL_RECOVERY and no subsequent automatic changes.
    def test_failed_rollback_blocks_manual_recovery(self):
        cfg, _p, _d, _s, yaml_path, tmpdir = self._case(
            "rollback-fail", server_kwargs={"functional_mode": "fail"})

        def corrupt_backup(name):
            if name == "after_applied":
                bdir = os.path.join(tmpdir, "backups")
                for fn in os.listdir(bdir):
                    with open(os.path.join(bdir, fn), "wb") as fh:
                        fh.write(b"corrupt-backup")

        r = run_maintenance_transaction(cfg, now_ns=BASE, crash_hook=corrupt_backup)
        self.assertEqual(r["outcome"], "BLOCKED_MANUAL_RECOVERY", r)
        self.assertEqual(r["exit_code"], 4)
        self.assertIn("BLOCKED_MANUAL_RECOVERY", r["transaction"]["reason_codes"])
        j = h4.read_transactions(cfg)
        self.assertEqual(j["transactions"][-1]["stage"], "BLOCKED_MANUAL_RECOVERY")
        self.assertTrue(j["transactions"][-1]["rollback_result"].startswith("FAILED:"))
        self.assertTrue(any(b["block_code"] == "BLOCKED_MANUAL_RECOVERY" and b["active"] == 1
                            for b in j["blocks"]))
        candidate_text = h4.read_text(yaml_path)
        self.assertIn("198.51.100.10", candidate_text)
        count_before = len(j["transactions"])
        r2 = run_maintenance_transaction(cfg, now_ns=BASE + 10 * SEC)
        self.assertEqual(r2["outcome"], "BLOCKED_MANUAL_RECOVERY")
        self.assertEqual(r2["exit_code"], 4)
        self.assertEqual(r2["transaction"]["reason_codes"], ["BLOCKED_MANUAL_RECOVERY"])
        self.assertEqual(len(h4.read_transactions(cfg)["transactions"]), count_before)
        self.assertEqual(h4.read_text(yaml_path), candidate_text)

    # 9. Crash at every critical stage, then recovery.
    def test_crash_at_each_critical_stage_and_recovery(self):
        stages = [
            ("after_prepared", None, False),
            ("after_backup", None, False),
            ("before_apply_write", None, False),
            ("after_apply_write", None, False),
            ("after_applied", None, False),
            ("before_verify", None, False),
            ("after_reload_request", None, False),
            ("after_verification", None, False),
            ("after_commit", None, True),
            ("before_rollback_restore", {"functional_mode": "fail"}, False),
            ("after_rollback", {"functional_mode": "fail"}, False),
        ]
        for stage, server_kwargs, expect_commit in stages:
            with self.subTest(stage=stage):
                cfg, _p, _d, _s, yaml_path, _t = self._case(
                    "crash-" + stage, server_kwargs=server_kwargs)
                original_sha = h4.file_sha(yaml_path)

                def hook(name, target=stage):
                    if name == target:
                        raise CrashSimulated(target)

                with self.assertRaises(CrashSimulated):
                    run_maintenance_transaction(cfg, now_ns=BASE, crash_hook=hook)
                r = recover_transactions(cfg, now_ns=BASE + 5 * SEC)
                j = h4.read_transactions(cfg)
                tx = j["transactions"][-1]
                if stage in ("after_reload_request", "after_verification",
                             "before_rollback_restore", "after_rollback"):
                    self.assertIn("RECOVERY_RELOAD_ACK", [e["stage"] for e in j["events"]])
                if expect_commit:
                    self.assertEqual(r["outcome"], "NOTHING_TO_RECOVER")
                    self.assertEqual(tx["stage"], "COMMITTED")
                    self.assertNotEqual(h4.file_sha(yaml_path), original_sha)
                    self.assertIn("198.51.100.10", h4.read_text(yaml_path))
                else:
                    self.assertEqual(r["outcome"], "RECOVERED", r)
                    self.assertIn(tx["stage"], ("ABORTED", "ROLLED_BACK"))
                    self.assertEqual(h4.file_sha(yaml_path), original_sha)
                    self.assertIn("198.51.100.1", h4.read_text(yaml_path))
                    self.assertEqual(j["blocks"], [])

    # 10. Re-run after an interrupted transaction auto-recovers before new work.
    def test_rerun_after_interrupted_transaction_recovers(self):
        cfg, _p, _d, _s, yaml_path, _t = self._case("rerun")

        def hook(name):
            if name == "after_apply_write":
                raise CrashSimulated(name)

        with self.assertRaises(CrashSimulated):
            run_maintenance_transaction(cfg, now_ns=BASE, crash_hook=hook)
        original_sha = h4.read_transactions(cfg)["transactions"][-1]["original_sha256"]
        self.assertNotEqual(h4.file_sha(yaml_path), original_sha)
        r = run_maintenance_transaction(cfg, now_ns=BASE + 5 * SEC)
        self.assertEqual(r["outcome"], "RECOVERED")
        self.assertEqual(r["exit_code"], 0)
        self.assertTrue(r["recovery"])
        self.assertEqual(h4.file_sha(yaml_path), original_sha)
        j = h4.read_transactions(cfg)
        self.assertEqual(j["transactions"][-1]["stage"], "ROLLED_BACK")
        self.assertEqual(j["blocks"], [])
        r2 = recover_transactions(cfg, now_ns=BASE + 6 * SEC)
        self.assertEqual(r2["outcome"], "NOTHING_TO_RECOVER")

    # 12. Gate blockers: common failure, unknown, recovering, healthy, cooldown.
    def test_gates_common_failure_unknown_recovering_healthy_and_cooldown(self):
        allow = [
            {"name": h2.WG_A, "transport": "wireguard", "path_kind": "direct",
             "profile": "DIRECT-WG", "generation": "g1", "active_endpoint": "198.51.100.1:2408"},
            {"name": h2.WG_B, "transport": "wireguard", "path_kind": "direct",
             "profile": "DIRECT-WG", "generation": "g1", "active_endpoint": "198.51.100.2:2408"},
        ]
        cfg, _p, _d, _s, yaml_path, _t = self._case("common", allowlist=allow)
        h4.seed_failed_proxy(cfg, BASE, proxy_name="WG-B", candidate=False)
        before = h4.file_sha(yaml_path)
        r = run_maintenance_transaction(cfg, now_ns=BASE)
        self.assertEqual(r["outcome"], "BLOCKED")
        self.assertIn("COMMON_FAILURE_GUARD", r["transaction"]["reason_codes"])
        self.assertEqual(h4.file_sha(yaml_path), before)
        self.assertEqual(h4.read_transactions(cfg)["transactions"], [])

        for sub, seed_kwargs, expected_reason, expected_outcome in (
            ("unknown", {"stale": True, "prev_state": "MONITORING"}, "UNKNOWN_BLOCKED", "BLOCKED"),
            ("recovering", {"health": "HEALTHY", "prev_state": "RECOVERING"}, "RECOVERING_BLOCKED", "BLOCKED"),
            ("healthy", {"health": "HEALTHY", "prev_state": "MONITORING"}, "HEALTHY_NO_LATENCY_REPLACEMENT", "NO_ACTION"),
        ):
            with self.subTest(case=sub):
                c2, _p2, _d2, _s2, y2, _t2 = self._case(sub, seed_kwargs=seed_kwargs)
                before2 = h4.file_sha(y2)
                res = run_maintenance_transaction(c2, now_ns=BASE)
                self.assertEqual(res["outcome"], expected_outcome)
                self.assertIn(expected_reason, res["transaction"]["reason_codes"])
                self.assertEqual(h4.file_sha(y2), before2)
                self.assertEqual(h4.read_transactions(c2)["transactions"], [])

        # Cooldown after a committed replacement blocks the next cycle.
        c3, _p3, _d3, _s3, y3, _t3 = self._case("cooldown")
        r3 = run_maintenance_transaction(c3, now_ns=BASE)
        self.assertEqual(r3["outcome"], "COMMITTED")
        after_commit = h4.file_sha(y3)
        r4 = run_maintenance_transaction(c3, now_ns=BASE + 10 * SEC)
        self.assertEqual(r4["outcome"], "BLOCKED")
        self.assertIn("COOLDOWN_ACTIVE", r4["transaction"]["reason_codes"])
        self.assertEqual(h4.file_sha(y3), after_commit)
        self.assertEqual(len(h4.read_transactions(c3)["transactions"]), 1)

    # 13. Maximum one replacement per day.
    def test_daily_replacement_limit(self):
        cfg, _p, _d, _s, yaml_path, _t = self._case("daily")
        r = run_maintenance_transaction(cfg, now_ns=BASE)
        self.assertEqual(r["outcome"], "COMMITTED")
        after_commit = h4.file_sha(yaml_path)
        h4.seed_failed_proxy(cfg, BASE + 20 * SEC)
        r2 = run_maintenance_transaction(cfg, now_ns=BASE + 20 * SEC)
        self.assertEqual(r2["outcome"], "BLOCKED")
        self.assertIn("DAILY_REPLACEMENT_LIMIT", r2["transaction"]["reason_codes"])
        self.assertEqual(h4.file_sha(yaml_path), after_commit)
        self.assertEqual(len(h4.read_transactions(cfg)["transactions"]), 1)

    # 14. SQLite v2 -> v3 migration preserves history and adds transaction tables/column.
    def test_sqlite_migration_v2_to_v3_preserves_history(self):
        db = os.path.join(self.tmp, "legacy-v2.sqlite3")
        v2_sql = storage.V2_TABLES_SQL.replace(",\n  endpoint TEXT\n);", "\n);")
        con = sqlite3.connect(db)
        try:
            con.executescript(storage.SCHEMA_SQL)
            con.executescript(v2_sql)
            con.execute("INSERT INTO meta(key,value) VALUES('schema_version','2')")
            con.execute("INSERT INTO monitor_runs (started_at_ns, finished_at_ns, outcome, api_status, mihomo_version, observations_seen, observations_new, config_fingerprint) VALUES (1,1,'OK','AVAILABLE','v1.19.36',1,1,'fp')")
            con.execute("INSERT INTO proxy_generations (instance_id, proxy_name, generation_id, generation_source, profile, transport, path_kind, started_at_ns, active) VALUES ('synthetic-instance','WG-A','g1','operator_config','DIRECT-WG','wireguard','direct',1,1)")
            con.execute("INSERT INTO observations (obs_key, run_id, generation_uid, instance_id, proxy_name, source, observed_at_ns, delay_ms, success, series) VALUES ('legacy-obs',1,1,'synthetic-instance','WG-A','mihomo_history',1,20,1,'main')")
            con.execute("INSERT INTO candidates (candidate_id, instance_id, profile, transport, path_kind, proto, source, first_seen_ns, last_seen_ns, fresh_until_ns, verification_attempts, verification_successes, verification_failures, qualification, suitability, reasons_json, updated_at_ns) VALUES ('legacy-cand','synthetic-instance','DIRECT-WG','wireguard','direct','wg','scout',1,1,99,1,1,0,'TUNNEL_VERIFIED','SUITABLE','[]',1)")
            con.execute("INSERT INTO api_failures (run_id, at_ns, endpoint, http_status, error_code, detail_redacted) VALUES (1,1,'version',503,'API_UNAVAILABLE','synthetic')")
            con.execute("INSERT INTO observation_gaps (instance_id, proxy_name, generation_uid, run_id, gap_start_ns, gap_end_ns, detected_at_ns, reason) VALUES ('synthetic-instance','WG-A',1,1,1,2,3,'TEST_GAP')")
            con.execute("INSERT INTO selected_exit_changes (run_id, group_name, previous_selected, new_selected, changed_at_ns) VALUES (1,'SYNTH-EXIT-GROUP','WG-B','WG-A',1)")
            con.execute("INSERT INTO observation_conflicts (obs_key, run_id, existing_delay_ms, incoming_delay_ms, detected_at_ns) VALUES ('legacy-obs',1,20,30,1)")
            con.execute("INSERT INTO run_group_state (run_id, group_name, selected, fixed, test_url_digest, reserve_state, members_total, members_available, observed_at_ns) VALUES (1,'SYNTH-EXIT-GROUP','WG-A','','dig','HEALTHY',2,1,1)")
            con.execute("INSERT INTO maintenance_runs (started_at_ns, finished_at_ns, outcome, mode, config_fingerprint, summary_redacted) VALUES (1,1,'OK','DRY_RUN','fp','synthetic')")
            con.execute("INSERT INTO maintenance_state (instance_id, proxy_name, state, state_since_ns, failure_start_ns, failure_windows, recovery_start_ns, recovery_successes, cooldown_until_ns, last_eval_ns, reasons_json) VALUES ('synthetic-instance','WG-A','FAILURE_CONFIRMED',1,1,1,NULL,0,NULL,1,'[\"SYNTH\"]')")
            con.execute("INSERT INTO active_verifications (run_id, instance_id, proxy_name, candidate_id, generation_uid, observed_at_ns, source, check_kind, profile, attempts_total, attempts_success, success, reason_code, detail_redacted) VALUES (1,'synthetic-instance','WG-A','legacy-cand',1,1,'maintenance.active.current','current','DIRECT-WG',1,1,1,'OK','synthetic')")
            con.execute("PRAGMA user_version = 2")
            con.commit()
        finally:
            con.close()
        conn = storage.open_db(db, readonly=False)
        try:
            self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], 3)
            self.assertEqual(conn.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()[0], "3")
            expected_counts = {
                "monitor_runs": 1, "proxy_generations": 1, "observations": 1,
                "api_failures": 1, "observation_gaps": 1, "selected_exit_changes": 1,
                "observation_conflicts": 1, "run_group_state": 1,
                "maintenance_runs": 1, "maintenance_state": 1, "active_verifications": 1,
                "candidates": 1,
            }
            for table, count in expected_counts.items():
                self.assertEqual(storage.count_table(conn, table), count, table)
            self.assertEqual(
                conn.execute("SELECT state FROM maintenance_state WHERE proxy_name='WG-A'").fetchone()[0],
                "FAILURE_CONFIRMED")
            cols = {row[1] for row in conn.execute("PRAGMA table_info(candidates)").fetchall()}
            self.assertIn("endpoint", cols)
            tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            for t in ("maintenance_transactions", "transaction_journal_events", "automation_blocks"):
                self.assertIn(t, tables)
            self.assertEqual(conn.execute("PRAGMA quick_check").fetchone()[0], "ok")
        finally:
            storage.close_db(conn)
        conn2 = storage.open_db(db, readonly=True)
        try:
            self.assertEqual(storage.count_table(conn2, "observations"), 1)
            self.assertEqual(storage.count_table(conn2, "maintenance_state"), 1)
        finally:
            storage.close_db(conn2)

    # 15. Monitor is not blocked by slow maintenance verification.
    def test_monitor_not_blocked_by_slow_maintenance_verification(self):
        cfg, _p, _d, _s, _y, tmpdir = self._case(
            "concurrency", server_kwargs={"functional_delay_s": 0.5}, api_timeout_ms=2000)
        fixture = h2.write_json(tmpdir, "fixture.json", h2.make_fixture({
            h2.WG_A: h2.make_proxy(name=h2.WG_A, history=[h2.history_entry(20, BASE - i * SEC) for i in range(5)]),
            "SYNTH-EXIT": h2.make_group(members=[h2.WG_A], now=h2.WG_A),
        }))
        out = {}

        def worker():
            try:
                out["tx"] = run_maintenance_transaction(cfg, now_ns=BASE)
            except Exception as exc:  # pragma: no cover - surfaced below
                out["error"] = exc

        th = threading.Thread(target=worker)
        th.start()
        time.sleep(0.15)
        t0 = time.monotonic()
        mon = run_monitor_once(cfg, mock_fixture=fixture, now_ns=BASE + SEC)
        elapsed = time.monotonic() - t0
        th.join(timeout=10)
        self.assertNotIn("error", out)
        self.assertIn("tx", out)
        self.assertNotEqual(mon.get("outcome"), "SKIPPED_OVERLAP")
        self.assertLess(elapsed, 0.45)
        self.assertEqual(out["tx"]["outcome"], "COMMITTED")

    # 16. Four independent instances stay isolated.
    def test_four_instance_isolation(self):
        cases = []
        for i in range(4):
            cases.append(self._case("inst-%d" % i, instance_id="inst-%d" % i, seed=(i == 0)))
        before = [h4.file_sha(c[4]) for c in cases]
        r = run_maintenance_transaction(cases[0][0], now_ns=BASE)
        self.assertEqual(r["outcome"], "COMMITTED")
        self.assertNotEqual(h4.file_sha(cases[0][4]), before[0])
        for i in range(1, 4):
            self.assertEqual(h4.file_sha(cases[i][4]), before[i])
            db_path = cases[i][0].storage.db_path
            self.assertFalse(os.path.exists(db_path))
        j0 = h4.read_transactions(cases[0][0])
        self.assertEqual(len(j0["transactions"]), 1)
        self.assertEqual(j0["blocks"], [])

    # 17. Secret redaction across report/journal and API auth.
    def test_secret_redaction_report_journal_and_api_secret(self):
        api_secret = h4.SENTINELS[-1]
        secret_path = h2.write_secret(self.tmp, content=api_secret, name="api-secret-success")
        cfg, _p, _d, server, yaml_path, _t = self._case(
            "secret", server_kwargs={"auth_secret": api_secret},
            secret_ref={"type": "file", "path": secret_path})
        r = run_maintenance_transaction(cfg, now_ns=BASE)
        self.assertEqual(r["outcome"], "COMMITTED", r)
        self.assertTrue(server.requests)
        self.assertTrue(all(q["auth_present"] and q["auth_ok"] for q in server.requests if q["path"] != "/configs" or True))
        self._assert_no_secrets(r)
        j = h4.read_transactions(cfg)
        self._assert_no_secrets(j)
        backup_path = j["transactions"][0]["backup_path"]
        self.assertEqual(os.stat(backup_path).st_mode & 0o777, 0o600)
        # Failure path redaction too.
        cfg2, _p2, _d2, _s2, yaml2, _t2 = self._case(
            "secret-fail", server_kwargs={"auth_secret": api_secret, "functional_mode": "fail"},
            secret_ref={"type": "file", "path": secret_path})
        r2 = run_maintenance_transaction(cfg2, now_ns=BASE)
        self.assertEqual(r2["outcome"], "ROLLED_BACK")
        self._assert_no_secrets(r2)
        self._assert_no_secrets(h4.read_transactions(cfg2))

    # 18. Config authorization and transaction target validation.
    def test_config_authorization_and_target_validation(self):
        tmp = os.path.join(self.tmp, "cfg")
        os.makedirs(tmp)
        yaml_path = h4.write_yaml(tmp)
        base = h4.make_auto_config(tmp, 9090, yaml_path, mode="AUTO_MAINTENANCE")
        validate_config_data(base)
        bad = json.loads(json.dumps(base))
        bad["maintenance"]["auto_maintenance_enabled"] = False
        with self.assertRaises(ConfigError) as ctx:
            validate_config_data(bad)
        self.assertEqual(ctx.exception.code, "CONFIG_AUTO_MAINTENANCE_NOT_AUTHORIZED")
        bad = json.loads(json.dumps(base))
        bad["maintenance"]["mode"] = "DRY_RUN"
        bad["maintenance"]["auto_maintenance_enabled"] = True
        with self.assertRaises(ConfigError) as ctx:
            validate_config_data(bad)
        self.assertEqual(ctx.exception.code, "CONFIG_MODE_CONFLICT")
        bad = json.loads(json.dumps(base))
        del bad["transaction"]
        with self.assertRaises(ConfigError) as ctx:
            validate_config_data(bad)
        self.assertEqual(ctx.exception.code, "CONFIG_TRANSACTION_REQUIRED")
        bad = json.loads(json.dumps(base))
        bad["transaction"]["proxy_name"] = "NOPE"
        with self.assertRaises(ConfigError) as ctx:
            validate_config_data(bad)
        self.assertEqual(ctx.exception.code, "CONFIG_TRANSACTION_TARGET_INVALID")
        bad = json.loads(json.dumps(base))
        bad["allowlist"][0]["profile"] = "DIRECT-AWG"
        with self.assertRaises(ConfigError) as ctx:
            validate_config_data(bad)
        self.assertEqual(ctx.exception.code, "CONFIG_TRANSACTION_TARGET_INVALID")
        bad = json.loads(json.dumps(base))
        bad["transaction"]["unknown"] = True
        with self.assertRaises(ConfigError) as ctx:
            validate_config_data(bad)
        self.assertEqual(ctx.exception.code, "CONFIG_UNKNOWN_FIELD")
        # Default schema v2 without maintenance remains MONITOR_ONLY-compatible.
        plain = h2.make_config(tmp)
        loaded = validate_config_data(plain)
        self.assertIsNone(loaded.maintenance)
        self.assertIsNone(loaded.transaction)

    # 19. Active vs passive client path allowlist.
    def test_active_client_path_allowlist_and_passive_isolation(self):
        active = ActiveMaintenanceClient("http://127.0.0.1:9090", 2000, 1048576)
        self.assertTrue(active._active_path("PUT", "/configs"))
        self.assertFalse(active._active_path("PUT", "/proxies"))
        self.assertFalse(active._active_path("DELETE", "/configs"))
        self.assertFalse(active._active_path("POST", "/configs"))
        self.assertFalse(active._active_path("GET", "/group/X/delay"))
        self.assertTrue(active._active_path(
            "GET", "/proxies/WG-A/delay?timeout=1000&url=https%3A%2F%2Fexample.invalid%2F204"))
        passive = PassiveClient("http://127.0.0.1:9090", 2000, 1048576)
        self.assertFalse(hasattr(passive, "reload_config"))
        self.assertFalse(hasattr(passive, "probe_proxy_delay"))
        with self.assertRaises(ApiError) as ctx:
            passive._request("/configs", "configs")
        self.assertEqual(ctx.exception.code, "API_FORBIDDEN_PATH")


if __name__ == "__main__":
    unittest.main()
