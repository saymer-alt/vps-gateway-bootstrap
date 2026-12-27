"""WEM MVP-3 maintenance DRY_RUN tests (M3-T01..T24, C01..C08). Synthetic/loopback only."""
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest

import helpers as base_helpers
import helpers_m2 as h2
from wem import storage
from wem.config import AllowlistEntry, ConfigError, load_config
from wem.generation import prepare_generation
from wem.maintenance import run_maintenance_dry_run
from wem.monitor import run_monitor_once
from wem.scout_runner import ScoutError, candidate_id_for, run_scout_discover

SEC = 1000000000
BASE = 2000000000000000000


def _script(tmp, name, behavior):
    log = os.path.join(tmp, name + ".calls")
    text = """#!__PYTHON__
import json, os, subprocess, sys, time
B = json.loads(__BEHAVIOR__)
LOG = __LOG__
try:
    with open(LOG, "a") as f:
        f.write(" ".join(sys.argv[1:]) + "\\n")
except OSError:
    pass
args = sys.argv[1:]
def arg(name, default=None):
    return args[args.index(name) + 1] if name in args and args.index(name) + 1 < len(args) else default
def result(working, torn, proto="wg"):
    return {"$schema": "https://raw.githubusercontent.com/vernette/warpscout/master/schema/warpscout-v1.schema.json",
            "version": 1, "proto": proto, "total": len(working) + len(torn),
            "working_count": len(working), "best": working[0]["endpoint"] if working else None,
            "picks": [working[0]] if working else [], "working": working, "torn": torn}
def emit(obj):
    if "-stream-json" in args:
        print(json.dumps({"event": "progress", "phase": "tunnels", "done": 0, "total": obj["total"]}))
        if obj["working"]:
            print(json.dumps({"event": "endpoint", "endpoint": obj["working"][0]}))
        print(json.dumps({"event": "done", "result": obj}))
    else:
        print(json.dumps(obj))
if not args or args[0] != "scan":
    sys.exit(2)
target = arg("-target")
port = arg("-port")
if target is None:
    if B.get("sleep_discover"):
        time.sleep(float(B["sleep_discover"]))
    if B.get("discover_error") == "nonzero":
        sys.stderr.write("SYNTH-STDERR-SENTINEL-DISCOVER\\n")
        sys.exit(7)
    if B.get("discover_error") == "malformed":
        sys.stdout.write("{not-json")
        sys.exit(0)
    if B.get("discover_error") == "huge":
        sys.stdout.write("x" * int(B.get("huge_bytes", 1000000)))
        sys.exit(0)
    if B.get("spawn_child"):
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        with open(B["child_pid_file"], "w") as fh:
            fh.write(str(child.pid))
    emit(B.get("discover") or result([], []))
    sys.exit(0)
ep = "%s:%s" % (target, port)
if B.get("sleep_verify"):
    time.sleep(float(B["sleep_verify"]))
if B.get("exit_verify_nonzero"):
    sys.stderr.write("SYNTH-STDERR-SENTINEL-VERIFY\\n")
    sys.exit(3)
current = B.get("current_target", "198.51.100.1:2408")
if ep == current:
    ok = bool(B.get("verify_current", False))
else:
    ok = bool(B.get("verify_candidate_map", {}).get(ep, B.get("verify_candidate", False)))
def ep_obj(torn):
    return {"endpoint": ep, "ip": target, "port": int(port), "seen_as": "SE", "node": "ARN",
            "node_city": "Stockholm", "node_country": "SE", "ping_ms": 5.0,
            "tun_ping_ms": 10.0, "loss_pct": 0.0, "speed_mbps": None,
            "measured": True, "torn": torn}
if ok:
    emit(result([ep_obj(False)], []))
else:
    emit(result([], []))
sys.exit(0)
"""
    text = text.replace("__PYTHON__", sys.executable).replace("__BEHAVIOR__", repr(json.dumps(behavior))).replace("__LOG__", repr(log))
    path = os.path.join(tmp, name + ".py")
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    os.chmod(path, 0o700)
    return path, log


def _scout(working, proto="wg"):
    return base_helpers.scout_result(working=working, proto=proto)


class MaintenanceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wem-m3-test-")

    def _make_cfg(self, behavior, maint=None, allowlist=None, monitor=None, instance_id="synthetic-instance", db_name="state/wem.sqlite3", lock_name="state/monitor.lock", config_name="config.json", make_exe=True):
        exe, log = _script(self.tmp, config_name.replace(".json", "-scout"), behavior or {}) if make_exe else ("/nonexistent/scout", None)
        account_path = os.path.join(self.tmp, "synthetic-warpscout-account.json")
        with open(account_path, "w", encoding="utf-8") as fh:
            fh.write("SYNTH-ACCOUNT-SENTINEL-NOT-READ-BY-WEM")
        m = {
            "enabled": True, "mode": "DRY_RUN", "active_checks_enabled": True,
            "scout_executable": exe, "sustained_failure_min_duration_s": 1,
            "sustained_failure_min_windows": 1, "active_failure_repeats": 1,
            "recovery_stable_duration_s": 100, "recovery_min_successes": 2,
            "cooldown_s": 600, "common_failure_min_proxies": 2,
            "scout_timeout_s": 2, "scout_max_stdout_bytes": 1000000,
            "scout_request_timeout_s": 2, "scout_account_file": account_path,
            "scout_stream_json": False,
            "candidate_ttl_s": 21600,
        }
        if maint:
            m.update(maint)
        if allowlist is None:
            allowlist = [{
                "name": h2.WG_A, "transport": "wireguard", "path_kind": "direct",
                "profile": "DIRECT-WG", "generation": "g1", "active_endpoint": "198.51.100.1:2408",
            }]
        else:
            allowlist = [dict(e, active_endpoint=e.get("active_endpoint", "198.51.100.1:2408")) for e in allowlist]
        cfg_dict = h2.make_config(self.tmp, mode="mock", allowlist=allowlist, monitor=monitor or {"min_samples": 2},
                                  instance_id=instance_id, db_name=db_name, lock_name=lock_name, config_name=config_name)
        cfg_dict["maintenance"] = m
        behavior["current_target"] = behavior.get("current_target", "198.51.100.1:2408")
        # rewrite script with current_target injected
        exe, log = _script(self.tmp, config_name.replace(".json", "-scout"), behavior) if make_exe else ("/nonexistent/scout", None)
        m["scout_executable"] = exe
        cfg_dict["maintenance"] = m
        path = h2.write_json(self.tmp, config_name, cfg_dict)
        return load_config(path), cfg_dict, log, exe

    def _seed(self, cfg, proxy, health, now_ns, profile="DIRECT-WG", transport="wireguard", path_kind="direct", generation="g1", gen_source="operator_config", count=5, generation_id=None):
        db = cfg.storage.db_path
        conn = storage.open_db(db, readonly=False, create_parent=True)
        try:
            with storage.write_transaction(conn):
                conn.execute("DELETE FROM observations WHERE instance_id=? AND proxy_name=?", (cfg.instance_id, proxy))
                row = conn.execute("SELECT generation_uid FROM proxy_generations WHERE instance_id=? AND proxy_name=? AND active=1",
                                   (cfg.instance_id, proxy)).fetchone()
                if row is None:
                    cur = conn.execute(
                        "INSERT INTO proxy_generations (instance_id, proxy_name, generation_id, generation_source, profile, transport, path_kind, started_at_ns, active) VALUES (?,?,?,?,?,?,?,?,1)",
                        (cfg.instance_id, proxy, generation_id if generation_id is not None else generation, gen_source, profile, transport, path_kind, now_ns))
                    gen_uid = cur.lastrowid
                else:
                    gen_uid = row[0]
                run_id = storage.insert_monitor_run(conn, now_ns, now_ns, "OK", "AVAILABLE", "v1.19.36", None, None, count, count, "fp")
                for i in range(count):
                    t = now_ns - (count - 1 - i) * 10 * SEC
                    delay = 25 if health == "HEALTHY" else 0
                    key = hashlib.sha256(("%s|%s|%s|%d|%d" % (proxy, health, now_ns, i, run_id)).encode()).hexdigest()
                    storage.insert_observation(conn, key, run_id, gen_uid, cfg.instance_id, proxy, t, delay, 1 if delay > 0 else 0, "main", None)
        finally:
            storage.close_db(conn)

    def _calls(self, log):
        if not os.path.exists(log):
            return []
        with open(log, encoding="utf-8") as fh:
            return [ln.strip() for ln in fh if ln.strip()]

    # M3-T01 sustained failure not confirmed on transient degradation; C01 no early discovery.
    def test_T01_sustained_failure_requires_confirmation(self):
        cfg, _, log, _ = self._make_cfg({}, maint={"sustained_failure_min_duration_s": 900, "sustained_failure_min_windows": 3})
        self._seed(cfg, h2.WG_A, "DEGRADED", BASE)
        r1 = run_maintenance_dry_run(cfg, now_ns=BASE)
        self.assertEqual(r1["proxies"][0]["maintenance_state"], "MONITORING")
        self.assertIn("SUSTAINED_DEGRADATION_PENDING", r1["proxies"][0]["reason_codes"])
        self._seed(cfg, h2.WG_A, "DEGRADED", BASE + 200 * SEC)
        r2 = run_maintenance_dry_run(cfg, now_ns=BASE + 200 * SEC)
        self.assertNotEqual(r2["proxies"][0]["maintenance_state"], "FAILURE_CONFIRMED")
        self.assertEqual(self._calls(log), [])

    # M3-T02 + C01 active current confirmation before FAILURE_CONFIRMED, discovery only after; M3-T19 separate sources.
    def test_T02_C01_active_confirmation_then_discovery_and_plan(self):
        behavior = {"discover": _scout([base_helpers.scout_endpoint()]), "verify_current": False, "verify_candidate": True}
        cfg, _, log, _ = self._make_cfg(behavior, maint={"sustained_failure_min_duration_s": 100, "sustained_failure_min_windows": 2})
        self._seed(cfg, h2.WG_A, "DEGRADED", BASE)
        run_maintenance_dry_run(cfg, now_ns=BASE)
        self._seed(cfg, h2.WG_A, "DEGRADED", BASE + 100 * SEC)
        r = run_maintenance_dry_run(cfg, now_ns=BASE + 100 * SEC)
        p = r["proxies"][0]
        self.assertEqual(p["maintenance_state"], "FAILURE_CONFIRMED")
        self.assertEqual(p["plan"]["status"], "PLAN_READY")
        self.assertFalse(r["automatic_changes_allowed"])
        self.assertFalse(r["plan_apply_allowed"])
        calls = self._calls(log)
        self.assertGreaterEqual(len(calls), 3)
        self.assertIn("scan", calls[0])
        self.assertIn("-target 198.51.100.1", calls[0])
        self.assertIn("scan", calls[1])
        self.assertNotIn("-target", calls[1])
        self.assertIn("-target 198.51.100.10", calls[2])
        self.assertIn("-a " + os.path.join(self.tmp, "synthetic-warpscout-account.json"), calls[0])
        # M3-T19: passive observations remain separate from active verification evidence.
        conn = storage.open_db(cfg.storage.db_path, readonly=True)
        try:
            self.assertEqual(storage.count_table(conn, "observations"), 5)
            self.assertGreaterEqual(storage.count_table(conn, "active_verifications"), 2)
            kinds = {row[0] for row in conn.execute("SELECT DISTINCT source FROM active_verifications")}
            self.assertEqual(kinds, {"maintenance.active.current", "maintenance.active.candidate"})
        finally:
            storage.close_db(conn)

    def _confirm(self, cfg, log, now=BASE, behavior=None):
        self._seed(cfg, h2.WG_A, "DEGRADED", now - SEC)
        run_maintenance_dry_run(cfg, now_ns=now - SEC)
        self._seed(cfg, h2.WG_A, "DEGRADED", now)
        return run_maintenance_dry_run(cfg, now_ns=now)

    # M3-T04 recovery hysteresis, M3-T05 failure in RECOVERING, M3-T06 cooldown, C02 cooldown absolute priority.
    def test_T04_T05_T06_C02_recovery_and_cooldown(self):
        behavior = {"discover": _scout([base_helpers.scout_endpoint()]), "verify_current": False, "verify_candidate": True}
        cfg, _, log, _ = self._make_cfg(behavior, maint={"sustained_failure_min_duration_s": 1, "sustained_failure_min_windows": 1, "active_failure_repeats": 1, "recovery_stable_duration_s": 100, "recovery_min_successes": 2, "cooldown_s": 600})
        self._confirm(cfg, log, BASE)
        t1 = BASE + 200 * SEC
        self._seed(cfg, h2.WG_A, "HEALTHY", t1)
        r1 = run_maintenance_dry_run(cfg, now_ns=t1)
        self.assertEqual(r1["proxies"][0]["maintenance_state"], "RECOVERING")
        t2 = t1 + 50 * SEC
        self._seed(cfg, h2.WG_A, "HEALTHY", t2)
        r2 = run_maintenance_dry_run(cfg, now_ns=t2)
        self.assertEqual(r2["proxies"][0]["maintenance_state"], "RECOVERING")
        t3 = t1 + 100 * SEC
        self._seed(cfg, h2.WG_A, "HEALTHY", t3)
        r3 = run_maintenance_dry_run(cfg, now_ns=t3)
        self.assertEqual(r3["proxies"][0]["maintenance_state"], "COOLDOWN")
        self.assertEqual(r3["proxies"][0]["plan"]["reason_codes"], ["COOLDOWN_ACTIVE"])
        before = len(self._calls(log))
        t4 = t3 + 10 * SEC
        self._seed(cfg, h2.WG_A, "DEGRADED", t4)
        r4 = run_maintenance_dry_run(cfg, now_ns=t4)
        self.assertEqual(r4["proxies"][0]["maintenance_state"], "COOLDOWN")
        self.assertEqual(r4["proxies"][0]["plan"]["reason_codes"], ["COOLDOWN_ACTIVE"])
        self.assertEqual(len(self._calls(log)), before)
        t5 = t3 + 601 * SEC
        self._seed(cfg, h2.WG_A, "HEALTHY", t5)
        r5 = run_maintenance_dry_run(cfg, now_ns=t5)
        self.assertEqual(r5["proxies"][0]["maintenance_state"], "MONITORING")

    def test_T05_failure_in_recovering_resets_to_failure_confirmed(self):
        behavior = {"discover": _scout([]), "verify_current": False, "verify_candidate": False}
        cfg, _, log, _ = self._make_cfg(behavior, maint={"sustained_failure_min_duration_s": 1, "sustained_failure_min_windows": 1, "active_failure_repeats": 1, "recovery_stable_duration_s": 100, "recovery_min_successes": 2})
        self._confirm(cfg, log, BASE)
        t1 = BASE + 200 * SEC
        self._seed(cfg, h2.WG_A, "HEALTHY", t1)
        self.assertEqual(run_maintenance_dry_run(cfg, now_ns=t1)["proxies"][0]["maintenance_state"], "RECOVERING")
        t2 = t1 + 10 * SEC
        self._seed(cfg, h2.WG_A, "DEGRADED", t2)
        r2 = run_maintenance_dry_run(cfg, now_ns=t2)
        self.assertEqual(r2["proxies"][0]["maintenance_state"], "FAILURE_CONFIRMED")
        self.assertIsNone(r2["proxies"][0]["cooldown_until_ns"])

    def test_T07_common_failure_guard_blocks_plan(self):
        allow = [
            {"name": h2.WG_A, "transport": "wireguard", "path_kind": "direct", "profile": "DIRECT-WG", "generation": "g1"},
            {"name": h2.WG_B, "transport": "wireguard", "path_kind": "direct", "profile": "DIRECT-WG", "generation": "g1"},
        ]
        behavior = {"discover": _scout([base_helpers.scout_endpoint()]), "verify_current": False, "verify_candidate": True}
        cfg, _, log, _ = self._make_cfg(behavior, allowlist=allow, maint={"sustained_failure_min_duration_s": 1, "sustained_failure_min_windows": 1, "common_failure_min_proxies": 2})
        self._seed(cfg, h2.WG_A, "DEGRADED", BASE)
        self._seed(cfg, h2.WG_B, "DEGRADED", BASE)
        r = run_maintenance_dry_run(cfg, now_ns=BASE)
        self.assertTrue(r["common_failure_guard"]["active"])
        self.assertEqual(r["common_failure_guard"]["affected"], 2)
        for p in r["proxies"]:
            self.assertIn("COMMON_FAILURE_GUARD", p["reason_codes"])
            self.assertIsNone(p["plan"])
        self.assertEqual(self._calls(log), [])

    def test_T08_healthy_not_replaced_for_latency(self):
        behavior = {"discover": _scout([base_helpers.scout_endpoint(ping_ms=1.0, tun_ping_ms=1.0)]), "verify_current": True, "verify_candidate": True}
        cfg, _, log, log_path = self._make_cfg(behavior)
        self._seed(cfg, h2.WG_A, "HEALTHY", BASE)
        r = run_maintenance_dry_run(cfg, now_ns=BASE)
        p = r["proxies"][0]
        self.assertEqual(p["maintenance_state"], "MONITORING")
        self.assertIn("HEALTHY_NO_LATENCY_REPLACEMENT", p["reason_codes"])
        self.assertIsNone(p["plan"])
        self.assertEqual(self._calls(log), [])

    # M3-T09, T15, T14, T12, T13 candidate suitability/ranking/freshness/transport.
    def test_T09_T15_scout_pass_not_proof_no_suitable_candidate(self):
        behavior = {"discover": _scout([base_helpers.scout_endpoint()]), "verify_current": False, "verify_candidate": False}
        cfg, _, _, _ = self._make_cfg(behavior, maint={"sustained_failure_min_duration_s": 1, "sustained_failure_min_windows": 1, "active_failure_repeats": 1})
        r = self._confirm(cfg, None)
        self.assertEqual(r["proxies"][0]["maintenance_state"], "FAILURE_CONFIRMED")
        self.assertEqual(r["proxies"][0]["plan"]["status"], "NO_SUITABLE_CANDIDATE")
        self.assertIn("NO_SUITABLE_CANDIDATE", r["proxies"][0]["plan"]["reason_codes"])

    def test_T14_suitability_beyond_latency_ranking(self):
        ep1 = base_helpers.scout_endpoint(ip="198.51.100.10", port=2408, ping_ms=1.0, tun_ping_ms=1.0)
        ep2 = base_helpers.scout_endpoint(ip="198.51.100.20", port=2408, ping_ms=99.0, tun_ping_ms=50.0)
        behavior = {"discover": _scout([ep1, ep2]), "verify_current": False, "verify_candidate_map": {"198.51.100.10:2408": False, "198.51.100.20:2408": True}}
        cfg, _, _, _ = self._make_cfg(behavior, maint={"sustained_failure_min_duration_s": 1, "sustained_failure_min_windows": 1, "active_failure_repeats": 1})
        r = self._confirm(cfg, None)
        plan = r["proxies"][0]["plan"]
        self.assertEqual(plan["status"], "PLAN_READY")
        expected = candidate_id_for(cfg.instance_id, "DIRECT-WG", "wireguard", "direct", "wg", "198.51.100.20:2408")
        self.assertEqual(plan["candidate_id"], expected)

    def test_T12_stale_candidate_rejected(self):
        behavior = {"discover": _scout([]), "verify_current": False, "verify_candidate": False}
        cfg, _, _, _ = self._make_cfg(behavior)
        conn = storage.open_db(cfg.storage.db_path, readonly=False, create_parent=True)
        try:
            with storage.write_transaction(conn):
                storage.upsert_candidate(conn, {
                    "candidate_id": "oldcand", "instance_id": cfg.instance_id, "profile": "DIRECT-WG",
                    "transport": "wireguard", "path_kind": "direct", "proto": "wg", "source": "scout",
                    "first_seen_ns": BASE - 1000 * SEC, "last_seen_ns": BASE - 1000 * SEC,
                    "fresh_until_ns": BASE - 1, "last_verified_ns": BASE - 1000 * SEC,
                    "verification_attempts": 1, "verification_successes": 1, "verification_failures": 0,
                    "qualification": "SYNTHETIC_VERIFIED", "suitability": "SUITABLE", "reasons_json": "[]",
                    "generation_ref": None, "updated_at_ns": BASE - 1000 * SEC})
        finally:
            storage.close_db(conn)
        r = self._confirm(cfg, None)
        plan = r["proxies"][0]["plan"]
        self.assertEqual(plan["status"], "NO_SUITABLE_CANDIDATE")
        self.assertIn("STALE_CANDIDATE", plan["reason_codes"])

    def test_T13_transport_incompatible_rejected(self):
        behavior = {"discover": _scout([base_helpers.scout_endpoint()], proto="awg"), "verify_current": False, "verify_candidate": False}
        cfg, _, _, _ = self._make_cfg(behavior)
        r = self._confirm(cfg, None)
        plan = r["proxies"][0]["plan"]
        self.assertEqual(plan["status"], "NO_SUITABLE_CANDIDATE")
        self.assertIn("TRANSPORT_INCOMPATIBLE", plan["reason_codes"])

    # M3-T16/T17 profile qualification boundaries.
    def test_T16_T17_awg_and_dialer_observation_only(self):
        for profile, transport, path_kind, expected in (
            ("DIRECT-AWG", "wireguard", "direct", "DIRECT_AWG_REQUIRES_QUALIFICATION"),
            ("DIALER-WG", "wireguard", "nested", "NESTED_PATH_OBSERVATION_ONLY"),
        ):
            allow = [{"name": h2.WG_A, "transport": transport, "path_kind": path_kind, "profile": profile, "generation": "g1"}]
            behavior = {"discover": _scout([base_helpers.scout_endpoint()]), "verify_current": False, "verify_candidate": True}
            cfg, _, log, _ = self._make_cfg(behavior, allowlist=allow, config_name="config-%s.json" % profile, db_name="state/%s.sqlite3" % profile, lock_name="state/%s.lock" % profile)
            self._seed(cfg, h2.WG_A, "DEGRADED", BASE, profile=profile, path_kind=path_kind)
            r = run_maintenance_dry_run(cfg, now_ns=BASE)
            p = r["proxies"][0]
            self.assertEqual(p["maintenance_state"], "UNKNOWN")
            self.assertIn(expected, p["reason_codes"])
            self.assertIsNone(p["plan"])
            self.assertEqual(self._calls(log), [])

    # M3-T18 generation history preservation and ambiguous block.
    def test_T18_generation_history_preserved_and_ambiguous_blocks(self):
        cfg, _, _, _ = self._make_cfg({})
        conn = storage.open_db(cfg.storage.db_path, readonly=False, create_parent=True)
        try:
            with storage.write_transaction(conn):
                g1 = prepare_generation(conn, cfg.instance_id, AllowlistEntry(h2.WG_A, "wireguard", "direct", "DIRECT-WG", "g1"), BASE)
                g2 = prepare_generation(conn, cfg.instance_id, AllowlistEntry(h2.WG_A, "wireguard", "direct", "DIRECT-WG", "g2"), BASE + 100 * SEC)
                rows = storage.fetch_generations(conn, cfg.instance_id, h2.WG_A, active_only=False)
                self.assertEqual(len(rows), 2)
                old = [r for r in rows if r["generation_id"] == "g1"][0]
                self.assertEqual(old["active"], 0)
                self.assertEqual(old["ended_at_ns"], BASE + 100 * SEC)
                self.assertEqual([r for r in rows if r["active"] == 1][0]["generation_id"], "g2")
        finally:
            storage.close_db(conn)

    # M3-T20 four-instance isolation.
    def test_T20_four_instance_isolation(self):
        states = ["HEALTHY", "DEGRADED", "HEALTHY", "DEGRADED"]
        for i, health in enumerate(states):
            cfg, _, _, _ = self._make_cfg({}, instance_id="inst-%d" % i, config_name="c%d.json" % i,
                                          db_name="state/i%d.sqlite3" % i, lock_name="state/i%d.lock" % i,
                                          maint={"sustained_failure_min_duration_s": 900, "sustained_failure_min_windows": 3})
            self._seed(cfg, h2.WG_A, health, BASE)
            r = run_maintenance_dry_run(cfg, now_ns=BASE)
            self.assertEqual(r["proxies"][0]["maintenance_state"], "MONITORING")
            conn = storage.open_db(cfg.storage.db_path, readonly=True)
            try:
                self.assertEqual(storage.count_table(conn, "maintenance_state"), 1)
                self.assertEqual(storage.count_table(conn, "observations"), 5)
            finally:
                storage.close_db(conn)

    # M3-T21 DRY_RUN no mutation.
    def test_T21_dry_run_no_mutation_and_templates(self):
        behavior = {"discover": _scout([base_helpers.scout_endpoint()]), "verify_current": False, "verify_candidate": True}
        cfg, cfg_dict, _, _ = self._make_cfg(behavior, config_name="c.json")
        with open(os.path.join(self.tmp, "c.json"), "rb") as fh:
            before = hashlib.sha256(fh.read()).hexdigest()
        r = self._confirm(cfg, None)
        with open(os.path.join(self.tmp, "c.json"), "rb") as fh:
            after = hashlib.sha256(fh.read()).hexdigest()
        self.assertEqual(before, after)
        self.assertFalse(r["automatic_changes_allowed"])
        self.assertFalse(r["plan_apply_allowed"])
        self.assertFalse(r["production_qualified"])
        code, out, err = base_helpers.run_cli(["maintenance", "dry-run", "--config", os.path.join(self.tmp, "c.json"), "--json"])
        self.assertIn(code, (0, 3))
        parsed = json.loads(out)
        self.assertEqual(parsed["mode"], "DRY_RUN")
        self.assertFalse(parsed["plan_apply_allowed"])
        self.assertFalse(parsed["automatic_changes_allowed"])
        root = os.path.dirname(os.path.dirname(__file__))
        with open(os.path.join(root, "systemd", "wem-maintenance.timer"), encoding="utf-8") as fh:
            timer = fh.read()
        with open(os.path.join(root, "systemd", "wem-maintenance.service"), encoding="utf-8") as fh:
            service = fh.read()
        self.assertIn("OnCalendar=*-*-* 04:00:00", timer)
        self.assertIn("Unit=wem-maintenance.service", timer)
        # M4-03: the maintenance unit runs the transactional maintenance entrypoint;
        # with mode=DRY_RUN it only validates/persists DRY_RUN_VALIDATED and never
        # mutates configuration or calls Mihomo apply/reload. AUTO_MAINTENANCE still
        # requires explicit mode/auto_maintenance_enabled and a separate OWNER GO.
        self.assertIn("maintenance run", service)
        self.assertIn("SuccessExitStatus=0 3", service)

    # M3-T03 unknown on ambiguous generation/API unavailable; no failure/plan.
    def test_T03_unknown_generation_blocks(self):
        cfg, _, _, _ = self._make_cfg({})
        self._seed(cfg, h2.WG_A, "DEGRADED", BASE, gen_source="unknown", generation="g1")
        r = run_maintenance_dry_run(cfg, now_ns=BASE)
        p = r["proxies"][0]
        self.assertEqual(p["maintenance_state"], "UNKNOWN")
        self.assertIn("AMBIGUOUS_HISTORY", p["reason_codes"])
        self.assertIsNone(p["plan"])

    # M3-T22 fail-closed on missing/stale evidence.
    def test_T22_unknown_no_plan(self):
        cfg, _, _, _ = self._make_cfg({})
        r = run_maintenance_dry_run(cfg, now_ns=BASE)
        p = r["proxies"][0]
        self.assertEqual(p["maintenance_state"], "UNKNOWN")
        self.assertIsNone(p["plan"])
        self._seed(cfg, h2.WG_A, "HEALTHY", BASE - 5000 * SEC)
        r2 = run_maintenance_dry_run(cfg, now_ns=BASE)
        self.assertEqual(r2["proxies"][0]["maintenance_state"], "UNKNOWN")
        self.assertIsNone(r2["proxies"][0]["plan"])

    # M3-T23 secret redaction and M3-T10/C04 adapter error bounds.
    def test_T23_secret_redaction_on_adapter_failure(self):
        behavior = {"discover": {}, "verify_current": False, "exit_verify_nonzero": True}
        cfg, _, _, _ = self._make_cfg(behavior)
        r = self._confirm(cfg, None)
        text = json.dumps(r)
        self.assertEqual(r["proxies"][0]["maintenance_state"], "UNKNOWN")
        self.assertNotIn("SYNTH-STDERR-SENTINEL", text)
        conn = storage.open_db(cfg.storage.db_path, readonly=True)
        try:
            rows = conn.execute("SELECT detail_redacted, reason_code FROM active_verifications").fetchall()
            self.assertTrue(rows)
            for detail, reason in rows:
                self.assertNotIn("SYNTH-STDERR-SENTINEL", str(detail))
                self.assertNotIn("SYNTH-STDERR-SENTINEL", str(reason))
        finally:
            storage.close_db(conn)

    def test_T10_T11_C04_adapter_errors_bounds_and_timeout(self):
        cases = [
            ("malformed", {"discover_error": "malformed"}, "SCOUT_MALFORMED"),
            ("nonzero", {"discover_error": "nonzero"}, "SCOUT_NONZERO_EXIT"),
            ("huge", {"discover_error": "huge", "huge_bytes": 100000}, "SCOUT_OUTPUT_LIMIT"),
        ]
        for name, behavior, expected in cases:
            exe, _ = _script(self.tmp, name, behavior)
            with self.assertRaises(ScoutError) as ctx:
                run_scout_discover(exe, 2, 1000, 1000, 20, retries=0)
            self.assertEqual(ctx.exception.code, expected)
        exe_to, _ = _script(self.tmp, "timeout", {"sleep_discover": 2})
        start = time.monotonic()
        with self.assertRaises(ScoutError) as ctx2:
            run_scout_discover(exe_to, 1, 1000, 1000, 20, retries=0)
        self.assertEqual(ctx2.exception.code, "SCOUT_TIMEOUT")
        self.assertLess(time.monotonic() - start, 1.8)
        exe_ok, _ = _script(self.tmp, "ok", {"discover": _scout([base_helpers.scout_endpoint(), base_helpers.scout_endpoint(ip="198.51.100.20")])})
        res = run_scout_discover(exe_ok, 2, 1000000, 100000, 1, retries=0)
        self.assertEqual(len(res["working"]), 1)

    # M3-T24 MVP-2 default compatibility; maintenance requires explicit config.
    def test_T24_maintenance_disabled_by_default(self):
        cfg_dict = h2.make_config(self.tmp, mode="mock")
        path = h2.write_json(self.tmp, "default.json", cfg_dict)
        cfg = load_config(path)
        self.assertIsNone(cfg.maintenance)
        with self.assertRaises(ConfigError) as ctx:
            run_maintenance_dry_run(cfg, now_ns=BASE)
        self.assertEqual(ctx.exception.code, "CONFIG_SCHEMA_VERSION")

    # C05 bounded storage retention policy.
    def test_C05_bounded_storage_retention(self):
        conn = storage.open_db(os.path.join(self.tmp, "ret.sqlite3"), readonly=False, create_parent=True)
        try:
            with storage.write_transaction(conn):
                old = BASE - 8 * 86400 * SEC
                recent = BASE - 6 * 86400 * SEC
                r_old = storage.insert_maintenance_run(conn, old, old, "DRY_RUN", "DRY_RUN", "fp", None)
                r_new = storage.insert_maintenance_run(conn, recent, recent, "DRY_RUN", "DRY_RUN", "fp", None)
                conn.execute("INSERT INTO active_verifications (run_id, instance_id, observed_at_ns, source, check_kind, profile, attempts_total, attempts_success, success, reason_code, detail_redacted) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                             (r_old, "synthetic-instance", old, "maintenance.active.current", "current", "DIRECT-WG", 1, 0, 0, "X", "X"))
                conn.execute("INSERT INTO active_verifications (run_id, instance_id, observed_at_ns, source, check_kind, profile, attempts_total, attempts_success, success, reason_code, detail_redacted) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                             (r_new, "synthetic-instance", recent, "maintenance.active.current", "current", "DIRECT-WG", 1, 1, 1, "OK", "OK"))
                for cid, ts in (("old", old), ("new", recent)):
                    conn.execute("INSERT INTO candidates (candidate_id, instance_id, profile, transport, path_kind, proto, source, first_seen_ns, last_seen_ns, fresh_until_ns, qualification, suitability, updated_at_ns) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                                 (cid, "synthetic-instance", "DIRECT-WG", "wireguard", "direct", "wg", "scout", ts, ts, ts + 3600 * SEC, "SCOUT_CANDIDATE", "REJECTED", ts))
                res = storage.prune_retention(conn, BASE, 30, generation_history_retention_days=365, active_retention_days=7, candidate_retention_days=7)
                self.assertTrue(res["pruned"])
                self.assertEqual(storage.count_table(conn, "active_verifications"), 1)
                self.assertEqual(storage.count_table(conn, "candidates"), 1)
                self.assertEqual(storage.count_table(conn, "maintenance_runs"), 1)
        finally:
            storage.close_db(conn)

    # C06 safe transactional migration from MVP-2 DB version 1 preserving history.
    def test_C06_migration_v1_to_v2_preserves_history(self):
        db = os.path.join(self.tmp, "legacy.sqlite3")
        con = sqlite3.connect(db)
        try:
            con.executescript(storage.SCHEMA_SQL)
            con.execute("INSERT INTO meta(key,value) VALUES('schema_version','1')")
            con.execute("INSERT INTO monitor_runs (started_at_ns, finished_at_ns, outcome, api_status, mihomo_version, error_code, error_detail_redacted, observations_seen, observations_new, config_fingerprint) VALUES (1,1,'OK','AVAILABLE','v1.19.36',NULL,NULL,1,1,'fp')")
            con.execute("INSERT INTO proxy_generations (instance_id, proxy_name, generation_id, generation_source, profile, transport, path_kind, started_at_ns, active) VALUES ('synthetic-instance','WG-A','g1','operator_config','DIRECT-WG','wireguard','direct',1,1)")
            con.execute("INSERT INTO observations (obs_key, run_id, generation_uid, instance_id, proxy_name, source, observed_at_ns, delay_ms, success, series) VALUES ('legacy-key',1,1,'synthetic-instance','WG-A','mihomo_history',1,20,1,'main')")
            con.execute("PRAGMA user_version = 1")
            con.commit()
        finally:
            con.close()
        conn = storage.open_db(db, readonly=False)
        try:
            self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], 3)
            self.assertEqual(conn.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()[0], "3")
            self.assertEqual(storage.count_table(conn, "observations"), 1)
            self.assertEqual(storage.count_table(conn, "candidates"), 0)
            self.assertEqual(conn.execute("PRAGMA quick_check").fetchone()[0], "ok")
        finally:
            storage.close_db(conn)
        conn2 = storage.open_db(db, readonly=True)
        try:
            self.assertEqual(storage.count_table(conn2, "observations"), 1)
        finally:
            storage.close_db(conn2)

    # C07 Maintenance closes DB before Scout scan so Monitor can write concurrently.
    def test_C07_monitor_not_blocked_by_maintenance_scan(self):
        behavior = {"discover": _scout([]), "verify_current": False, "sleep_verify": 0.5}
        cfg, cfg_dict, _, _ = self._make_cfg(behavior, config_name="c7.json")
        self._seed(cfg, h2.WG_A, "DEGRADED", BASE)
        fixture = h2.write_json(self.tmp, "fixture.json", h2.make_fixture({
            h2.WG_A: h2.make_proxy(name=h2.WG_A, history=[h2.history_entry(20, BASE - i * SEC) for i in range(5)]),
            "SYNTH-EXIT": h2.make_group(members=[h2.WG_A], now=h2.WG_A),
        }))
        out = {}
        def maint_worker():
            out["maintenance"] = run_maintenance_dry_run(cfg, now_ns=BASE + 5 * SEC)
        th = threading.Thread(target=maint_worker)
        th.start()
        time.sleep(0.15)
        t0 = time.monotonic()
        mon = run_monitor_once(cfg, mock_fixture=fixture, now_ns=BASE + 6 * SEC)
        elapsed = time.monotonic() - t0
        th.join()
        self.assertNotEqual(mon.get("outcome"), "SKIPPED_OVERLAP")
        self.assertLess(elapsed, 0.4)
        self.assertIn("maintenance", out)
        self.assertIsNotNone(out["maintenance"]["run_id"])

    # C08 ResourceWarning regression command is validated by the test run; verify explicit default config.
    def test_C08_packaging_resources_closed(self):
        root = os.path.dirname(os.path.dirname(__file__))
        path = os.path.join(root, "tests", "test_mvp2_packaging.py")
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        self.assertNotIn("install = open(", text)
        self.assertIn("with open(os.path.join(WEM_ROOT, \"docs\", \"linux-install.md\")", text)


if __name__ == "__main__":
    unittest.main()
