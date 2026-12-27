"""MVP-2 history, storage, generation and coordinator-finding tests (M2-T01..T08, T16, T17, T19, T22, T23, T33, C01-C05)."""
import hashlib
import json
import os
import shutil
import sqlite3
import tempfile
import unittest

import helpers_m2 as h2
from wem.config import ConfigError, load_config
from wem.history import (
    compute_metrics,
    normalize_history,
    observation_key,
    parse_rfc3339_ns,
    url_digest,
)
from wem.monitor import run_monitor_once
from wem.models import HistoryError, StorageError
from wem import storage
from wem.status_live import build_status_report

SEC = 1000000000


class HistoryStorageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wem-m2-history-")
        self.base = 1798560000 * SEC

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _run(self, cfg, proxies_map, now_ns, fixture_name="fixture.json"):
        fixture_path = h2.write_json(self.tmp, fixture_name, h2.make_fixture(proxies_map))
        cfg_path = h2.write_json(self.tmp, "config.json", cfg)
        config = load_config(cfg_path)
        return run_monitor_once(config, live=False, mock_fixture=fixture_path, now_ns=now_ns)

    def _db(self, cfg):
        return storage.open_db(cfg["storage"]["db_path"], readonly=True)

    # M2-T01 duplicate history
    def test_T01_duplicate_history_not_double_counted(self):
        entries = [h2.history_entry(20 + i, self.base - (50 - i * 10) * SEC) for i in range(5)]
        proxies = {h2.WG_A: h2.make_proxy(history=entries), "SYNTH-EXIT": h2.make_group(members=[h2.WG_A])}
        cfg = h2.make_config(self.tmp)
        r1 = self._run(cfg, proxies, self.base)
        self.assertEqual(r1["observations_new"], 5)
        r2 = self._run(cfg, proxies, self.base + 5 * SEC)
        self.assertEqual(r2["observations_new"], 0)
        conn = self._db(cfg)
        try:
            self.assertEqual(storage.count_table(conn, "observations"), 5)
        finally:
            storage.close_db(conn)
        self.assertEqual(r2["proxies"][0]["metrics"]["total_observations"], 5)

    # M2-T02 unordered history
    def test_T02_unordered_history_sorted_by_timestamp(self):
        t = self.base
        entries = [
            h2.history_entry(30, t - 10 * SEC),
            h2.history_entry(10, t - 30 * SEC),
            h2.history_entry(20, t - 20 * SEC),
        ]
        proxies = {h2.WG_A: h2.make_proxy(history=entries), "SYNTH-EXIT": h2.make_group(members=[h2.WG_A])}
        cfg = h2.make_config(self.tmp, monitor={"min_samples": 2})
        result = self._run(cfg, proxies, t)
        conn = self._db(cfg)
        try:
            rows = storage.fetch_observations(conn, "synthetic-instance", proxy_name=h2.WG_A)
            self.assertEqual([r["observed_at_ns"] for r in rows], [t - 30 * SEC, t - 20 * SEC, t - 10 * SEC])
        finally:
            storage.close_db(conn)
        m = result["proxies"][0]["metrics"]
        self.assertEqual(m["last_successful_at_ns"], t - 10 * SEC)
        self.assertEqual(m["consecutive_successes"], 3)

    # M2-T03 nanosecond precision and offsets
    def test_T03_nanosecond_timestamps_and_offsets(self):
        a = parse_rfc3339_ns("2026-12-26T16:00:00.123456789+03:00")
        b = parse_rfc3339_ns("2026-12-26T13:00:00.123456789Z")
        self.assertEqual(a, b)
        self.assertEqual(a % SEC, 123456789)
        with self.assertRaises(HistoryError):
            parse_rfc3339_ns("2026-12-26T13:00:00.1234567890Z")
        t1 = self.base - 20 * SEC + 123456789
        t2 = t1 + 1
        entries = [h2.history_entry(20, t1), h2.history_entry(21, t2)]
        proxies = {h2.WG_A: h2.make_proxy(history=entries), "SYNTH-EXIT": h2.make_group(members=[h2.WG_A])}
        cfg = h2.make_config(self.tmp, monitor={"min_samples": 2})
        self._run(cfg, proxies, self.base)
        conn = self._db(cfg)
        try:
            ts = [r["observed_at_ns"] for r in storage.fetch_observations(conn, "synthetic-instance", h2.WG_A)]
        finally:
            storage.close_db(conn)
        self.assertEqual(ts, [t1, t2])
        self.assertEqual(ts[1] - ts[0], 1)

    # M2-T04 conflicting observation
    def test_T04_conflicting_observation_records_event_not_overwrite(self):
        t = self.base - 30 * SEC
        proxies = {h2.WG_A: h2.make_proxy(history=[h2.history_entry(20, t)]),
                   "SYNTH-EXIT": h2.make_group(members=[h2.WG_A])}
        cfg = h2.make_config(self.tmp, monitor={"min_samples": 2})
        self._run(cfg, proxies, self.base)
        proxies2 = {h2.WG_A: h2.make_proxy(history=[h2.history_entry(77, t)]),
                    "SYNTH-EXIT": h2.make_group(members=[h2.WG_A])}
        self._run(cfg, proxies2, self.base + 1 * SEC)
        conn = self._db(cfg)
        try:
            obs = storage.fetch_observations(conn, "synthetic-instance", h2.WG_A)
            self.assertEqual(len(obs), 1)
            self.assertEqual(obs[0]["delay_ms"], 20)
            conflict = conn.execute("SELECT existing_delay_ms, incoming_delay_ms FROM observation_conflicts").fetchone()
            self.assertEqual((conflict[0], conflict[1]), (20, 77))
        finally:
            storage.close_db(conn)

    # M2-T05 history truncation (10-entry FIFO)
    def test_T05_history_truncation_store_only_observed(self):
        old = [h2.history_entry(10 + i, self.base - (100 - i * 10) * SEC) for i in range(10)]
        proxies = {h2.WG_A: h2.make_proxy(history=old), "SYNTH-EXIT": h2.make_group(members=[h2.WG_A])}
        cfg = h2.make_config(self.tmp, monitor={"min_samples": 2})
        r1 = self._run(cfg, proxies, self.base)
        self.assertEqual(r1["observations_new"], 10)
        new_entry = h2.history_entry(90, self.base + 5 * SEC)
        truncated = old[1:] + [new_entry]
        proxies2 = {h2.WG_A: h2.make_proxy(history=truncated), "SYNTH-EXIT": h2.make_group(members=[h2.WG_A])}
        r2 = self._run(cfg, proxies2, self.base + 20 * SEC)
        self.assertEqual(r2["observations_new"], 1)
        conn = self._db(cfg)
        try:
            obs = storage.fetch_observations(conn, "synthetic-instance", h2.WG_A)
            self.assertEqual(len(obs), 11)
        finally:
            storage.close_db(conn)

    # M2-T06 restart/reload (empty history, gap, no fabricated failures)
    def test_T06_restart_empty_history_gap_and_no_fabricated_failures(self):
        entries = [h2.history_entry(20, self.base - (60 - i * 10) * SEC) for i in range(5)]
        proxies = {h2.WG_A: h2.make_proxy(history=entries), "SYNTH-EXIT": h2.make_group(members=[h2.WG_A])}
        cfg = h2.make_config(self.tmp, monitor={"min_samples": 2})
        self._run(cfg, proxies, self.base)
        restart_proxies = {h2.WG_A: h2.make_proxy(history=[]), "SYNTH-EXIT": h2.make_group(members=[h2.WG_A])}
        r2 = self._run(cfg, restart_proxies, self.base + 200 * SEC)
        self.assertEqual(r2["observations_new"], 0)
        self.assertEqual(r2["exit_code"], 3)
        conn = self._db(cfg)
        try:
            obs = storage.fetch_observations(conn, "synthetic-instance", h2.WG_A)
            self.assertEqual(len(obs), 5)
            self.assertEqual(sum(1 for o in obs if o["success"] == 0), 0)
            gap = conn.execute("SELECT gap_start_ns, gap_end_ns, reason FROM observation_gaps WHERE reason='NO_NEW_OBSERVATIONS'").fetchone()
            self.assertIsNotNone(gap)
            self.assertEqual(gap[1], self.base + 200 * SEC)
        finally:
            storage.close_db(conn)
        self.assertIn("STALE_OBSERVATION", r2["proxies"][0]["reason_codes"])

    # M2-T07 generation change boundary (C02)
    def test_T07_generation_change_boundary_no_old_history_transfer(self):
        t0 = self.base
        entries1 = [h2.history_entry(20, t0 - 30 * SEC), h2.history_entry(21, t0 - 20 * SEC)]
        proxies1 = {h2.WG_A: h2.make_proxy(history=entries1), "SYNTH-EXIT": h2.make_group(members=[h2.WG_A])}
        cfg1 = h2.make_config(self.tmp, allowlist=[{"name": h2.WG_A, "transport": "wireguard", "path_kind": "direct", "profile": "DIRECT-WG", "generation": "g1"}])
        self._run(cfg1, proxies1, t0)
        t1 = t0 + 100 * SEC
        cfg2_data = h2.make_config(self.tmp, allowlist=[{"name": h2.WG_A, "transport": "wireguard", "path_kind": "direct", "profile": "DIRECT-WG", "generation": "g2"}])
        entries_change = [h2.history_entry(20, t0 - 30 * SEC), h2.history_entry(99, t1 - 5 * SEC)]
        proxies2 = {h2.WG_A: h2.make_proxy(history=entries_change), "SYNTH-EXIT": h2.make_group(members=[h2.WG_A])}
        r2 = self._run(cfg2_data, proxies2, t1, fixture_name="fixture2.json")
        self.assertEqual(r2["observations_new"], 0)
        self.assertTrue(r2["proxies"][0]["generation_changed"])
        t2 = t1 + 300 * SEC
        entries3 = [h2.history_entry(20, t0 - 30 * SEC), h2.history_entry(30, t1 + 100 * SEC), h2.history_entry(31, t1 + 200 * SEC)]
        proxies3 = {h2.WG_A: h2.make_proxy(history=entries3), "SYNTH-EXIT": h2.make_group(members=[h2.WG_A])}
        r3 = self._run(cfg2_data, proxies3, t2, fixture_name="fixture3.json")
        self.assertEqual(r3["observations_new"], 2)
        conn = storage.open_db(cfg2_data["storage"]["db_path"], readonly=True)
        try:
            gens = storage.fetch_generations(conn, "synthetic-instance", h2.WG_A, active_only=False)
            self.assertEqual(len(gens), 2)
            self.assertEqual(gens[0]["generation_id"], "g1")
            self.assertEqual(gens[0]["active"], 0)
            self.assertEqual(gens[1]["generation_id"], "g2")
            self.assertEqual(gens[1]["active"], 1)
            old_obs = [o for o in storage.fetch_observations(conn, "synthetic-instance", h2.WG_A) if o["generation_uid"] == gens[0]["generation_uid"]]
            new_obs = [o for o in storage.fetch_observations(conn, "synthetic-instance", h2.WG_A) if o["generation_uid"] == gens[1]["generation_uid"]]
            self.assertEqual(len(old_obs), 2)
            self.assertEqual(sorted(o["delay_ms"] for o in new_obs), [30, 31])
        finally:
            storage.close_db(conn)

    # M2-T08 unknown generation
    def test_T08_unknown_generation_marks_unknown(self):
        entries = [h2.history_entry(20, self.base - (50 - i * 10) * SEC) for i in range(5)]
        proxies = {h2.WG_A: h2.make_proxy(history=entries), "SYNTH-EXIT": h2.make_group(members=[h2.WG_A])}
        cfg = h2.make_config(self.tmp, allowlist=[{"name": h2.WG_A, "transport": "wireguard", "path_kind": "direct", "profile": "DIRECT-WG"}])
        result = self._run(cfg, proxies, self.base)
        proxy = result["proxies"][0]
        self.assertEqual(proxy["generation_state"], "GENERATION_UNKNOWN")
        self.assertEqual(proxy["state"], "UNKNOWN")
        self.assertIn("GENERATION_UNKNOWN", proxy["reason_codes"])
        conn = self._db(cfg)
        try:
            gens = storage.fetch_generations(conn, "synthetic-instance", h2.WG_A)
            self.assertEqual(gens[0]["generation_source"], "unknown")
            self.assertIsNone(gens[0]["generation_id"])
        finally:
            storage.close_db(conn)

    # M2-T16 database reopen / permissions / quick_check
    def test_T16_database_reopen_status_and_permissions(self):
        entries = [h2.history_entry(20 + i, self.base - (50 - i * 5) * SEC) for i in range(5)]
        proxies = {h2.WG_A: h2.make_proxy(history=entries), "SYNTH-EXIT": h2.make_group(members=[h2.WG_A])}
        cfg = h2.make_config(self.tmp, monitor={"min_samples": 2})
        r1 = self._run(cfg, proxies, self.base)
        self.assertEqual(r1["exit_code"], 0)
        passive_cfg = json.loads(json.dumps(cfg))
        passive_cfg["mihomo"]["mode"] = "passive"
        cfg_path = h2.write_json(self.tmp, "config-passive.json", passive_cfg)
        config = load_config(cfg_path)
        report = build_status_report(config, now_ns=self.base + 1 * SEC)
        self.assertEqual(report["overall_state"], "HEALTHY")
        self.assertEqual(report["exit_code"], 0)
        self.assertEqual(report["proxies"][0]["metrics"]["total_observations"], 5)
        db_path = cfg["storage"]["db_path"]
        self.assertEqual(os.stat(db_path).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(os.path.dirname(db_path)).st_mode & 0o777, 0o700)
        con = sqlite3.connect(db_path)
        try:
            self.assertEqual(con.execute("PRAGMA user_version").fetchone()[0], 3)
            self.assertEqual(con.execute("PRAGMA quick_check").fetchone()[0], "ok")
        finally:
            con.close()

    # M2-T17 interrupted transaction / safe rollback
    def test_T17_interrupted_transaction_preserves_existing_history(self):
        entries = [h2.history_entry(20, self.base - (50 - i * 10) * SEC) for i in range(5)]
        proxies = {h2.WG_A: h2.make_proxy(history=entries), "SYNTH-EXIT": h2.make_group(members=[h2.WG_A])}
        cfg = h2.make_config(self.tmp, monitor={"min_samples": 2})
        self._run(cfg, proxies, self.base)
        conn = storage.open_db(cfg["storage"]["db_path"], readonly=False)
        try:
            gens = storage.fetch_generations(conn, "synthetic-instance", h2.WG_A)
            with self.assertRaises(RuntimeError):
                with storage.write_transaction(conn):
                    run_id = storage.insert_monitor_run(conn, self.base, self.base, "OK", "AVAILABLE", "v1.19.36", None, None, 0, 1, "fp")
                    storage.insert_observation(conn, "rollback-key", run_id, gens[0]["generation_uid"],
                                               "synthetic-instance", h2.WG_A, self.base, 25, 1, "main", None)
                    raise RuntimeError("simulated interruption")
            self.assertEqual(storage.count_table(conn, "observations"), 5)
            self.assertEqual(storage.count_table(conn, "monitor_runs"), 1)
            self.assertEqual(conn.execute("PRAGMA quick_check").fetchone()[0], "ok")
        finally:
            storage.close_db(conn)

    # M2-T19 retention across bounded tables
    def test_T19_retention_prunes_all_bounded_tables_and_throttles(self):
        cfg = h2.make_config(self.tmp)
        conn = storage.open_db(cfg["storage"]["db_path"], readonly=False, create_parent=True)
        try:
            old_ts = self.base - 40 * 86400 * SEC
            recent_ts = self.base - 1 * 86400 * SEC
            with storage.write_transaction(conn):
                old_run = storage.insert_monitor_run(conn, old_ts, old_ts, "OK", "AVAILABLE", "v1.19.36", None, None, 1, 1, "fp")
                new_run = storage.insert_monitor_run(conn, recent_ts, recent_ts, "OK", "AVAILABLE", "v1.19.36", None, None, 1, 1, "fp")
                conn.execute("INSERT INTO proxy_generations (instance_id, proxy_name, generation_id, generation_source, profile, transport, path_kind, started_at_ns, ended_at_ns, active) VALUES ('synthetic-instance','WG-OLD','g0','operator_config','DIRECT-WG','wireguard','direct',?,?,0)", (old_ts, old_ts))
                old_gen = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
                conn.execute("INSERT INTO proxy_generations (instance_id, proxy_name, generation_id, generation_source, profile, transport, path_kind, started_at_ns, active) VALUES ('synthetic-instance','WG-A','g1','operator_config','DIRECT-WG','wireguard','direct',?,1)", (old_ts,))
                new_gen = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
                storage.insert_observation(conn, "old-obs", old_run, old_gen, "synthetic-instance", "WG-OLD", old_ts, 20, 1, "main", None)
                storage.insert_observation(conn, "new-obs", new_run, new_gen, "synthetic-instance", "WG-A", recent_ts, 20, 1, "main", None)
                storage.insert_api_failure(conn, old_run, old_ts, "proxies", 503, "API_UNAVAILABLE", "x")
                storage.insert_api_failure(conn, new_run, recent_ts, "proxies", 503, "API_UNAVAILABLE", "x")
                storage.insert_gap_if_new(conn, "synthetic-instance", "WG-OLD", old_gen, old_run, old_ts, old_ts, old_ts, "OBSERVATION_GAP")
                storage.insert_gap_if_new(conn, "synthetic-instance", "WG-A", new_gen, new_run, recent_ts, recent_ts, recent_ts, "OBSERVATION_GAP")
                storage.insert_selected_exit_change(conn, old_run, "SYNTH-EXIT", "A", "B", old_ts)
                storage.insert_selected_exit_change(conn, new_run, "SYNTH-EXIT", "B", "A", recent_ts)
                storage.insert_conflict(conn, "old-key", old_run, 1, 2, old_ts)
                storage.insert_conflict(conn, "new-key", new_run, 1, 2, recent_ts)
                storage.upsert_group_state(conn, old_run, "OLD-GROUP", "A", None, None, "UNKNOWN", 2, 0, old_ts)
                storage.upsert_group_state(conn, new_run, "SYNTH-EXIT", "A", None, None, "AVAILABLE", 2, 1, recent_ts)
            with storage.write_transaction(conn):
                res1 = storage.prune_retention(conn, self.base, 30)
                res2 = storage.prune_retention(conn, self.base + 1 * SEC, 30)
            self.assertTrue(res1["pruned"])
            self.assertFalse(res2["pruned"])
            self.assertEqual(storage.count_table(conn, "observations"), 1)
            self.assertEqual(storage.count_table(conn, "api_failures"), 1)
            self.assertEqual(storage.count_table(conn, "observation_gaps"), 1)
            self.assertEqual(storage.count_table(conn, "selected_exit_changes"), 1)
            self.assertEqual(storage.count_table(conn, "observation_conflicts"), 1)
            self.assertEqual(storage.count_table(conn, "run_group_state"), 1)
            self.assertEqual(storage.count_table(conn, "monitor_runs"), 1)
            self.assertEqual(storage.count_table(conn, "proxy_generations"), 1)
        finally:
            storage.close_db(conn)

    # M2-T22 no new observations
    def test_T22_no_new_observations_not_failure(self):
        entries = [h2.history_entry(20, self.base - (50 - i * 10) * SEC) for i in range(5)]
        proxies = {h2.WG_A: h2.make_proxy(history=entries), "SYNTH-EXIT": h2.make_group(members=[h2.WG_A])}
        cfg = h2.make_config(self.tmp, monitor={"min_samples": 2})
        self._run(cfg, proxies, self.base)
        r2 = self._run(cfg, proxies, self.base + 150 * SEC)
        self.assertEqual(r2["observations_new"], 0)
        self.assertEqual(r2["exit_code"], 3)
        self.assertEqual(r2["proxies"][0]["metrics"]["failed_observations"], 0)
        self.assertGreater(r2["proxies"][0]["freshness_s"], 120)
        self.assertIn("STALE_OBSERVATION", r2["proxies"][0]["reason_codes"])
        conn = self._db(cfg)
        try:
            self.assertEqual(storage.count_table(conn, "observations"), 5)
            self.assertGreaterEqual(conn.execute("SELECT COUNT(*) FROM observation_gaps WHERE reason='NO_NEW_OBSERVATIONS'").fetchone()[0], 1)
        finally:
            storage.close_db(conn)

    # M2-T23 alive/history contradiction
    def test_T23_alive_history_contradiction(self):
        now = self.base
        successes = [{"observed_at_ns": now - (100 - i * 10) * SEC, "delay_ms": 20, "success": 1} for i in range(9)]
        failures = [{"observed_at_ns": now - 5 * SEC, "delay_ms": 0, "success": 0}]
        m = compute_metrics(successes + failures, now, 86400, 90, 5, 120, 90.0, 70.0, alive=True)
        self.assertEqual(m["state"], "SUSPECT")
        self.assertIn("ALIVE_HISTORY_CONTRADICTION", m["reason_codes"])
        m2 = compute_metrics(successes, now, 86400, 90, 5, 120, 90.0, 70.0, alive=False)
        self.assertEqual(m2["state"], "SUSPECT")
        self.assertIn("ALIVE_HISTORY_CONTRADICTION", m2["reason_codes"])
        m3 = compute_metrics(successes, now, 86400, 90, 5, 120, 90.0, 70.0, alive=True)
        self.assertEqual(m3["state"], "HEALTHY")

    # M2-T33 metrics and windows
    def test_T33_metrics_and_windows(self):
        now = 7 * 86400 * SEC + self.base
        def obs(ts, delay):
            return {"observed_at_ns": ts, "delay_ms": delay, "success": 1 if delay > 0 else 0}
        observations = [
            obs(now - 10 * 60 * SEC, 10),
            obs(now - 5 * 60 * SEC, 20),
            obs(now - 2 * 60 * SEC, 30),
            obs(now - 90 * 60 * SEC, 0),
            obs(now - 25 * 3600 * SEC, 40),
            obs(now - 6 * 86400 * SEC, 0),
        ]
        m15 = compute_metrics(observations, now, 900, 90, 2, 300, 90.0, 70.0)
        self.assertEqual((m15["total_observations"], m15["successful_observations"], m15["failed_observations"]), (3, 3, 0))
        self.assertAlmostEqual(m15["success_rate"], 1.0)
        self.assertEqual(m15["mean_successful_delay_ms"], 20.0)
        self.assertEqual(m15["median_successful_delay_ms"], 20.0)
        self.assertEqual(m15["consecutive_successes"], 3)
        self.assertEqual(m15["consecutive_failures"], 0)
        self.assertAlmostEqual(m15["freshness_s"], 120.0)
        self.assertEqual(m15["gap_count"], 2)
        m1h = compute_metrics(observations, now, 3600, 90, 2, 300, 90.0, 70.0)
        self.assertEqual((m1h["total_observations"], m1h["successful_observations"], m1h["failed_observations"]), (3, 3, 0))
        self.assertAlmostEqual(m1h["success_rate"], 1.0)
        self.assertEqual(m1h["consecutive_failures"], 0)
        self.assertEqual(m1h["gap_count"], 2)
        m24 = compute_metrics(observations, now, 86400, 90, 2, 300, 90.0, 70.0)
        self.assertEqual((m24["total_observations"], m24["successful_observations"], m24["failed_observations"]), (4, 3, 1))
        self.assertAlmostEqual(m24["success_rate"], 0.75)
        self.assertEqual(m24["gap_count"], 3)
        m7d = compute_metrics(observations, now, 604800, 90, 2, 300, 90.0, 70.0)
        self.assertEqual(m7d["total_observations"], 6)
        self.assertEqual(m7d["failed_observations"], 2)
        self.assertEqual(m7d["consecutive_failures"], 0)
        self.assertNotIn("packet_loss", m7d)
        # median for even samples
        even = [obs(now - 30 * SEC, 10), obs(now - 20 * SEC, 20), obs(now - 10 * SEC, 30), obs(now - 5 * SEC, 40)]
        self.assertEqual(compute_metrics(even, now, 900, 90, 2, 300, 90.0, 70.0)["median_successful_delay_ms"], 25.0)

    # C01 state precedence
    def test_C01_state_precedence(self):
        now = self.base
        low = [{"observed_at_ns": now - (30 - i) * SEC, "delay_ms": 0 if i < 8 else 20,
                "success": 0 if i < 8 else 1} for i in range(10)]
        # insufficient evidence must be UNKNOWN even with low success rate
        m = compute_metrics(low[:2], now, 86400, 90, 5, 120, 90.0, 70.0)
        self.assertEqual(m["state"], "UNKNOWN")
        self.assertIn("INSUFFICIENT_EVIDENCE", m["reason_codes"])
        # stale must be UNKNOWN even with low rate and enough samples
        stale = [dict(o, observed_at_ns=o["observed_at_ns"] - 500 * SEC) for o in low]
        m2 = compute_metrics(stale, now, 86400, 90, 5, 120, 90.0, 70.0)
        self.assertEqual(m2["state"], "UNKNOWN")
        self.assertIn("STALE_OBSERVATION", m2["reason_codes"])
        # unknown generation / ambiguous / API unavailable -> UNKNOWN regardless of rate
        for kwargs, code in (
            ({"generation_known": False}, "GENERATION_UNKNOWN"),
            ({"ambiguous": True}, "AMBIGUOUS_HISTORY"),
            ({"api_available": False}, "API_UNAVAILABLE"),
        ):
            base_kwargs = dict(generation_known=True, ambiguous=False, api_available=True)
            base_kwargs.update(kwargs)
            m3 = compute_metrics(low, now, 86400, 90, 5, 120, 90.0, 70.0, **base_kwargs)
            self.assertEqual(m3["state"], "UNKNOWN")
            self.assertIn(code, m3["reason_codes"])
        # sufficient data thresholds; FAILED never produced passively
        self.assertEqual(compute_metrics(low, now, 86400, 90, 5, 120, 90.0, 70.0)["state"], "DEGRADED")
        mid = [{"observed_at_ns": now - (30 - i) * SEC, "delay_ms": 20 if i < 8 else 0,
                "success": 1 if i < 8 else 0} for i in range(10)]
        self.assertEqual(compute_metrics(mid, now, 86400, 90, 5, 120, 90.0, 70.0)["state"], "SUSPECT")
        high = [{"observed_at_ns": now - (30 - i) * SEC, "delay_ms": 20, "success": 1} for i in range(10)]
        self.assertEqual(compute_metrics(high, now, 86400, 90, 5, 120, 90.0, 70.0)["state"], "HEALTHY")
        self.assertNotIn(compute_metrics(low, now, 86400, 90, 5, 120, 90.0, 70.0)["state"], ("FAILED",))

    # C02 generation limitations: unknown/boundary/ambiguity/immutable
    def test_C02_generation_limitations_and_ambiguity(self):
        entries = [h2.history_entry(20, self.base - 20 * SEC)]
        proxies = {h2.WG_A: h2.make_proxy(history=entries), "SYNTH-EXIT": h2.make_group(members=[h2.WG_A])}
        cfg1 = h2.make_config(self.tmp, allowlist=[{"name": h2.WG_A, "transport": "wireguard", "path_kind": "direct", "profile": "DIRECT-WG", "generation": "g1"}])
        self._run(cfg1, proxies, self.base)
        cfg2 = h2.make_config(self.tmp, allowlist=[{"name": h2.WG_A, "transport": "wireguard", "path_kind": "direct", "profile": "DIRECT-WG", "generation": "g2"}])
        self._run(cfg2, proxies, self.base + 100 * SEC, fixture_name="f2.json")
        cfg3 = h2.make_config(self.tmp, allowlist=[{"name": h2.WG_A, "transport": "wireguard", "path_kind": "direct", "profile": "DIRECT-WG", "generation": "g1"}])
        r3 = self._run(cfg3, proxies, self.base + 200 * SEC, fixture_name="f3.json")
        self.assertEqual(r3["proxies"][0]["generation_state"], "AMBIGUOUS_HISTORY")
        self.assertEqual(r3["proxies"][0]["state"], "UNKNOWN")
        self.assertIn("AMBIGUOUS_HISTORY", r3["proxies"][0]["reason_codes"])
        conn = storage.open_db(cfg3["storage"]["db_path"], readonly=True)
        try:
            gens = storage.fetch_generations(conn, "synthetic-instance", h2.WG_A, active_only=False)
            self.assertEqual(len(gens), 3)
            self.assertEqual(gens[2]["generation_source"], "unknown")
            self.assertNotEqual(gens[2]["generation_uid"], gens[0]["generation_uid"])
        finally:
            storage.close_db(conn)
        # immutable fields cannot change under the same token
        cfg_bad = h2.make_config(self.tmp, allowlist=[{"name": h2.WG_A, "transport": "wireguard", "path_kind": "direct", "profile": "DIRECT-AWG", "generation": "g2"}])
        with self.assertRaises(ConfigError) as ctx:
            self._run(cfg_bad, proxies, self.base + 300 * SEC, fixture_name="f4.json")
        self.assertEqual(ctx.exception.code, "GENERATION_IMMUTABLE_FIELDS_CHANGED")

    # C03 separate main/extra series and no raw URL storage
    def test_C03_series_not_mixed_and_url_not_stored_raw(self):
        url = "https://example.invalid/private-path?token=SENTINEL-URL-SECRET"
        main = [h2.history_entry(20, self.base - (60 - i * 10) * SEC) for i in range(5)]
        extra_hist = [h2.history_entry(0, self.base - (60 - i * 10) * SEC) for i in range(5)]
        proxies = {
            h2.WG_A: h2.make_proxy(history=main, extra={url: {"alive": True, "history": extra_hist}}),
            "SYNTH-EXIT": h2.make_group(members=[h2.WG_A]),
        }
        cfg = h2.make_config(self.tmp, monitor={"min_samples": 2})
        result = self._run(cfg, proxies, self.base)
        proxy = result["proxies"][0]
        labels = sorted(proxy["metrics_by_series"].keys())
        self.assertIn("main", labels)
        extra_labels = [l for l in labels if l.startswith("extra:")]
        self.assertEqual(len(extra_labels), 1)
        self.assertAlmostEqual(proxy["metrics_by_series"]["main"]["success_rate"], 1.0)
        self.assertAlmostEqual(proxy["metrics_by_series"][extra_labels[0]]["success_rate"], 0.0)
        self.assertEqual(proxy["metrics_by_series"]["main"]["source"], "mihomo_history.main")
        self.assertEqual(proxy["metrics_by_series"][extra_labels[0]]["source"], "mihomo_history.extra")
        raw_result = json.dumps(result)
        self.assertNotIn("SENTINEL-URL-SECRET", raw_result)
        self.assertNotIn(url, raw_result)
        with open(cfg["storage"]["db_path"], "rb") as fh:
            db_bytes = fh.read()
        self.assertNotIn(b"SENTINEL-URL-SECRET", db_bytes)
        conn = self._db(cfg)
        try:
            rows = storage.fetch_observations(conn, "synthetic-instance", h2.WG_A)
            series = sorted(set(r["series"] for r in rows))
            self.assertEqual(series, ["extra", "main"])
            digest = hashlib.sha256(url.encode("utf-8")).hexdigest()
            extra_rows = [r for r in rows if r["series"] == "extra"]
            self.assertTrue(all(r["test_url_digest"] == digest for r in extra_rows))
        finally:
            storage.close_db(conn)

    # C04/C05 storage bounds/permissions and portability constraints
    def test_C04_C05_storage_bounds_permissions_portability(self):
        entries = [h2.history_entry(20, self.base - 20 * SEC)]
        proxies = {h2.WG_A: h2.make_proxy(history=entries), "SYNTH-EXIT": h2.make_group(members=[h2.WG_A])}
        cfg = h2.make_config(self.tmp, monitor={"min_samples": 1, "retention_days": 30})
        self._run(cfg, proxies, self.base)
        db_path = cfg["storage"]["db_path"]
        self.assertEqual(os.stat(db_path).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(os.path.dirname(db_path)).st_mode & 0o777, 0o700)
        for suffix in ("-wal", "-shm"):
            p = db_path + suffix
            if os.path.exists(p):
                self.assertEqual(os.stat(p).st_mode & 0o777, 0o600)
        wem_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "wem")
        for name in os.listdir(wem_dir):
            if not name.endswith(".py"):
                continue
            with open(os.path.join(wem_dir, name), encoding="utf-8") as fh:
                text = fh.read()
            self.assertNotIn("VACUUM", text, name)
            self.assertNotIn("/var/lib/wem", text, name)
            self.assertNotIn("/etc/wem", text, name)
            self.assertNotIn("import systemd", text, name)


if __name__ == "__main__":
    unittest.main()
