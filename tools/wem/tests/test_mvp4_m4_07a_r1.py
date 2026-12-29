"""WEM-M4-07A-R1 targeted regression tests (synthetic fixtures; no external scans)."""
import hashlib
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import time
import unittest
from unittest import mock

import helpers as base_helpers
import helpers_m2 as h2
from wem import storage
from wem.config import load_config
from wem.maintenance import _plan_for_failure, run_maintenance_dry_run
from wem.qualification import _Budget, _BudgetStop, run_qualification
from wem.scout_runner import run_scout_discover, run_scout_verify, run_verification_batch

SEC = 1000000000
BASE = 2000000000000000000
CURRENT = "198.51.100.1:2408"
CANDIDATE = "198.51.100.10:2408"
CANDIDATE2 = "198.51.100.20:2408"


def _write_script(tmp, behavior, name="scout.py"):
    log = os.path.join(tmp, name + ".calls")
    code = r'''#!__PY__
import json, os, subprocess, sys, time
B = json.loads(__BEHAVIOR__)
LOG = __LOG__
try:
    with open(LOG, "a", encoding="utf-8") as fh:
        fh.write(" ".join(sys.argv[1:]) + "\n")
except OSError:
    pass
args = sys.argv[1:]
if not args or args[0] != "scan":
    sys.exit(2)
def arg(flag, default=None):
    return args[args.index(flag) + 1] if flag in args and args.index(flag) + 1 < len(args) else default
def ep_obj(ip, port, torn=False):
    return {"endpoint": "%s:%d" % (ip, port), "ip": ip, "port": int(port),
            "seen_as": "SE", "node": "ARN", "node_city": "Stockholm",
            "node_country": "SE", "ping_ms": 5.0, "tun_ping_ms": 10.0,
            "loss_pct": 0.0, "speed_mbps": None, "measured": True, "torn": bool(torn)}
def result(working, torn, total):
    return {"$schema": "https://raw.githubusercontent.com/vernette/warpscout/master/schema/warpscout-v1.schema.json",
            "version": 1, "proto": B.get("proto", "wg"), "total": int(total),
            "working_count": len(working), "best": working[0]["endpoint"] if working else None,
            "picks": [working[0]] if working else [], "working": list(working), "torn": list(torn)}
def emit(obj, rc):
    if "-stream-json" in args:
        if B.get("stream_error"):
            print(json.dumps({"event": "error", "error": "synthetic stream error"}))
            sys.exit(rc if rc else 1)
        print(json.dumps({"event": "progress", "phase": "tunnels", "done": 0, "total": obj["total"]}))
        if obj["working"]:
            print(json.dumps({"event": "endpoint", "endpoint": obj["working"][0]}))
        print(json.dumps({"event": "done", "result": obj}))
    else:
        sys.stdout.write(json.dumps(obj))
    sys.stdout.flush()
    sys.exit(rc)
target = arg("-target")
port = int(arg("-port", "2408"))
if target is None or "," in target:
    if B.get("discovery_sleep"):
        time.sleep(float(B["discovery_sleep"]))
    if B.get("discovery_error") == "account":
        sys.stderr.write("SYNTH-NO-ACCOUNT-SENTINEL\n")
        sys.exit(1)
    if B.get("discovery_error") == "nonzero":
        sys.stderr.write("SYNTH-DISCOVERY-STDERR-SENTINEL\n")
        sys.exit(7)
    if B.get("discovery_error") == "invalid":
        sys.stdout.write("{not-json")
        sys.exit(B.get("discovery_exit", 0))
    if B.get("discovery_error") == "incomplete":
        sys.stdout.write('{"$schema":"https://raw.githubusercontent.com/vernette/warpscout/master/schema/warpscout-v1.schema.json"}')
        sys.exit(B.get("discovery_exit", 0))
    ips = target.split(",") if target else ["198.51.100.10"]
    working = []
    for spec in B.get("discover_working", []):
        ip, p = spec.rsplit(":", 1)
        working.append(ep_obj(ip, int(p)))
    rc = 0
    if not working:
        if B.get("discovery_exit1", True):
            rc = 1
    else:
        rc = int(B.get("discovery_working_exit", 0))
    emit(result(working, [], len(ips)), rc)
ep = "%s:%d" % (target, port)
if B.get("verify_timeout"):
    time.sleep(float(B["verify_timeout"]))
if B.get("spawn_child"):
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(20)"])
    if B.get("pid_file"):
        with open(B["pid_file"], "w", encoding="utf-8") as fh:
            fh.write(str(child.pid))
mode = B.get("verify_modes", {}).get(ep, B.get("verify_default", "fail_exit1"))
if mode == "ok":
    emit(result([ep_obj(target, port)], [], 1), 0)
elif mode == "fail_exit0":
    emit(result([], [], 1), 0)
elif mode == "torn_exit0":
    emit(result([], [ep_obj(target, port, torn=True)], 1), 0)
elif mode == "fail_exit1":
    emit(result([], [], 1), 1)
elif mode == "invalid_exit1":
    sys.stdout.write("{not-json")
    sys.exit(1)
elif mode == "incomplete_exit1":
    sys.stdout.write(json.dumps({"$schema": "x", "version": 1}))
    sys.exit(1)
elif mode == "account_error":
    sys.stderr.write("no WARP account at synthetic-account.json\n")
    sys.exit(1)
elif mode == "nonzero7":
    sys.exit(7)
elif mode == "timeout":
    time.sleep(5)
    sys.exit(1)
else:
    emit(result([], [], 1), 1)
'''
    code = code.replace("__PY__", sys.executable).replace("__BEHAVIOR__", repr(json.dumps(behavior))).replace("__LOG__", repr(log))
    path = os.path.join(tmp, name)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(code)
    os.chmod(path, 0o700)
    return path, log


def _calls(log):
    if not os.path.exists(log):
        return []
    with open(log, encoding="utf-8") as fh:
        return [line.strip() for line in fh if line.strip()]


def _make_config(tmp, behavior, *, allowlist=None, maint=None, qual=None,
                 instance_id="qual-instance", db_name="qual/q.sqlite3",
                 lock_name="qual/q.lock", config_name="qual.json", script_name="scout.py"):
    script, log = _write_script(tmp, behavior, name=script_name)
    account = os.path.join(tmp, "synthetic-account.json")
    if not os.path.exists(account):
        with open(account, "w", encoding="utf-8") as fh:
            fh.write("SYNTH-ACCOUNT-SENTINEL-NOT-READ-BY-WEM")
    if allowlist is None:
        allowlist = [{
            "name": h2.WG_A, "transport": "wireguard", "path_kind": "direct",
            "profile": "DIRECT-WG", "generation": "g1", "active_endpoint": CURRENT,
        }]
    m = {
        "enabled": True, "mode": "DRY_RUN", "active_checks_enabled": True,
        "scout_executable": script, "scout_account_file": account,
        "sustained_failure_min_duration_s": 1, "sustained_failure_min_windows": 1,
        "active_failure_repeats": 1, "common_failure_min_proxies": 2,
        "scout_timeout_s": 2, "scout_request_timeout_s": 1,
        "scout_max_stdout_bytes": 1000000, "scout_max_stderr_bytes": 10000,
        "scout_stream_json": False, "candidate_ttl_s": 21600,
    }
    if maint:
        m.update(maint)
    q = {
        "targets": ["198.51.100.10", "198.51.100.20"], "ports": [2408],
        "max_targets": 2, "max_ports": 1, "max_subprocesses": 4,
        "max_candidates": 2, "max_verification_candidates": 1, "max_repeats": 2,
        "request_timeout_s": 1, "process_timeout_s": 2, "cycle_time_budget_s": 10,
        "proxy_name": h2.WG_A,
    }
    if qual:
        q.update(qual)
    cfg_dict = h2.make_config(tmp, mode="mock", allowlist=allowlist, monitor={"min_samples": 2},
                              instance_id=instance_id, db_name=db_name, lock_name=lock_name,
                              config_name=config_name)
    cfg_dict["maintenance"] = m
    cfg_dict["qualification"] = q
    path = h2.write_json(tmp, config_name, cfg_dict)
    return load_config(path), cfg_dict, path, script, log


def _seed(cfg, now_ns, proxy=h2.WG_A, profile="DIRECT-WG", transport="wireguard", path_kind="direct", count=5):
    conn = storage.open_db(cfg.storage.db_path, readonly=False, create_parent=True)
    try:
        with storage.write_transaction(conn):
            conn.execute("DELETE FROM observations WHERE instance_id=? AND proxy_name=?", (cfg.instance_id, proxy))
            row = conn.execute(
                "SELECT generation_uid FROM proxy_generations WHERE instance_id=? AND proxy_name=? AND active=1",
                (cfg.instance_id, proxy)).fetchone()
            if row is None:
                cur = conn.execute(
                    "INSERT INTO proxy_generations (instance_id, proxy_name, generation_id, generation_source, profile, transport, path_kind, started_at_ns, active) VALUES (?,?,?,?,?,?,?,?,1)",
                    (cfg.instance_id, proxy, "g1", "operator_config", profile, transport, path_kind, now_ns))
                gen_uid = cur.lastrowid
            else:
                gen_uid = row[0]
            run_id = storage.insert_monitor_run(conn, now_ns, now_ns, "OK", "AVAILABLE", "v1.19.36", None, None, count, count, "fp")
            for i in range(count):
                t = now_ns - (count - 1 - i) * 10 * SEC
                key = hashlib.sha256(("%s|%s|%d" % (proxy, now_ns, i)).encode()).hexdigest()
                storage.insert_observation(conn, key, run_id, gen_uid, cfg.instance_id, proxy, t, 0, 0, "main", None)
    finally:
        storage.close_db(conn)


class ScoutExitContractTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wem-07a-r1-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_completed_negative_verification_exit1_with_complete_report(self):
        exe, _ = _write_script(self.tmp, {"verify_default": "fail_exit1"})
        out = run_scout_verify(exe, "198.51.100.10", 2408, CANDIDATE, 2, 100000, 10000)
        self.assertFalse(out["success"])
        self.assertEqual(out["reason_code"], "TUNNEL_VERIFY_FAILED")
        bat = run_verification_batch(exe, "198.51.100.10", 2408, CANDIDATE, 2, 2, 100000, 10000)
        self.assertTrue(bat["available"])
        self.assertEqual(bat["attempts_total"], 2)
        self.assertEqual(bat["attempts_success"], 0)
        self.assertEqual(bat["attempts_done"], 2)
        self.assertIsNone(bat["error_code"])

    def test_exit1_invalid_incomplete_account_and_nonzero_preserve_unknown(self):
        for mode, expected in (
            ("invalid_exit1", "SCOUT_MALFORMED_JSON"),
            ("incomplete_exit1", "SCOUT_INCOMPLETE_REPORT"),
            ("account_error", "SCOUT_NONZERO_EXIT"),
            ("nonzero7", "SCOUT_NONZERO_EXIT"),
        ):
            with self.subTest(mode=mode):
                exe, _ = _write_script(self.tmp, {"verify_default": mode}, name="s-%s.py" % mode)
                with self.assertRaises(Exception) as ctx:
                    run_scout_verify(exe, "198.51.100.10", 2408, CANDIDATE, 2, 100000, 10000)
                self.assertEqual(getattr(ctx.exception, "code", None), expected)
                bat = run_verification_batch(exe, "198.51.100.10", 2408, CANDIDATE, 1, 2, 100000, 10000)
                self.assertFalse(bat["available"])
                self.assertEqual(bat["error_code"], expected)

    def test_verification_timeout_remains_unknown(self):
        exe, _ = _write_script(self.tmp, {"verify_default": "timeout"})
        bat = run_verification_batch(exe, "198.51.100.10", 2408, CANDIDATE, 1, 0.3, 100000, 10000)
        self.assertFalse(bat["available"])
        self.assertEqual(bat["error_code"], "SCOUT_TIMEOUT")

    def test_discovery_accepts_exit1_only_with_complete_empty_result(self):
        exe, _ = _write_script(self.tmp, {"discover_working": []})
        out = run_scout_discover(exe, 2, 100000, 10000, 4, retries=0,
                                 target_ips=["198.51.100.10", "198.51.100.20"], target_port=2408)
        self.assertEqual(out["working"], [])
        self.assertEqual(out["working_count"], 0)
        exe2, _ = _write_script(self.tmp, {"discovery_error": "invalid", "discovery_exit": 1}, name="di.py")
        with self.assertRaises(Exception):
            run_scout_discover(exe2, 2, 100000, 10000, 4, retries=0,
                               target_ips=["198.51.100.10", "198.51.100.20"], target_port=2408)

    def test_verified_torn_endpoint_is_not_working(self):
        exe, _ = _write_script(self.tmp, {"verify_default": "torn_exit0"})
        bat = run_verification_batch(exe, "198.51.100.10", 2408, CANDIDATE, 1, 2, 100000, 10000)
        self.assertTrue(bat["available"])
        self.assertEqual(bat["attempts_success"], 0)


class MaintenanceQualificationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wem-07a-maint-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_exit1_negative_confirms_failure_and_reaches_discovery(self):
        behavior = {"discover_working": [CANDIDATE],
                    "verify_modes": {CANDIDATE: "ok"}, "verify_default": "fail_exit1"}
        cfg, _, _, _, log = _make_config(self.tmp, behavior, config_name="m.json",
                                         db_name="mstate/w.sqlite3", lock_name="mstate/l.lock")
        _seed(cfg, BASE)
        run_maintenance_dry_run(cfg, now_ns=BASE)
        _seed(cfg, BASE + 2 * SEC)
        r = run_maintenance_dry_run(cfg, now_ns=BASE + 2 * SEC)
        p = r["proxies"][0]
        self.assertEqual(p["maintenance_state"], "FAILURE_CONFIRMED")
        self.assertEqual(p["plan"]["status"], "PLAN_READY")
        calls = _calls(log)
        self.assertEqual(len(calls), 3)
        self.assertIn("-target 198.51.100.1 -port 2408", calls[0])
        self.assertNotIn("-target", calls[1])
        self.assertIn("-target 198.51.100.10 -port 2408", calls[2])

    def test_exit1_invalid_report_keeps_unknown_and_blocks_discovery(self):
        behavior = {"discover_working": [CANDIDATE], "verify_default": "invalid_exit1"}
        cfg, _, _, _, log = _make_config(self.tmp, behavior, config_name="bad.json",
                                         db_name="badstate/w.sqlite3", lock_name="badstate/l.lock")
        _seed(cfg, BASE)
        run_maintenance_dry_run(cfg, now_ns=BASE)
        _seed(cfg, BASE + 2 * SEC)
        r = run_maintenance_dry_run(cfg, now_ns=BASE + 2 * SEC)
        p = r["proxies"][0]
        self.assertEqual(p["maintenance_state"], "UNKNOWN")
        self.assertNotIn("PLAN_READY", json.dumps(p))
        self.assertEqual(len(_calls(log)), 1)  # current verification only; no discovery

    def test_verification_timeout_keeps_unknown_and_blocks_discovery(self):
        behavior = {"discover_working": [CANDIDATE], "verify_default": "timeout"}
        cfg, _, _, _, log = _make_config(self.tmp, behavior, config_name="tout.json",
                                         db_name="toutstate/w.sqlite3", lock_name="toutstate/l.lock",
                                         maint={"scout_timeout_s": 1})
        _seed(cfg, BASE)
        run_maintenance_dry_run(cfg, now_ns=BASE)
        _seed(cfg, BASE + 2 * SEC)
        r = run_maintenance_dry_run(cfg, now_ns=BASE + 2 * SEC)
        p = r["proxies"][0]
        self.assertEqual(p["maintenance_state"], "UNKNOWN")
        self.assertEqual(len(_calls(log)), 1)

    def test_common_failure_guard_still_blocks_discovery(self):
        allow = [
            {"name": h2.WG_A, "transport": "wireguard", "path_kind": "direct", "profile": "DIRECT-WG", "generation": "g1", "active_endpoint": CURRENT},
            {"name": h2.WG_B, "transport": "wireguard", "path_kind": "direct", "profile": "DIRECT-WG", "generation": "g1", "active_endpoint": "198.51.100.2:2408"},
        ]
        behavior = {"discover_working": [CANDIDATE], "verify_default": "fail_exit1"}
        cfg, _, _, _, log = _make_config(self.tmp, behavior, allowlist=allow, config_name="guard.json",
                                         db_name="guardstate/w.sqlite3", lock_name="guardstate/l.lock")
        _seed(cfg, BASE, proxy=h2.WG_A)
        _seed(cfg, BASE, proxy=h2.WG_B)
        r = run_maintenance_dry_run(cfg, now_ns=BASE)
        self.assertTrue(r["common_failure_guard"]["active"])
        self.assertEqual(_calls(log), [])
        for p in r["proxies"]:
            self.assertIn("COMMON_FAILURE_GUARD", p["reason_codes"])

    def test_cached_current_endpoint_excluded_and_same_ip_different_port_eligible(self):
        behavior = {"discover_working": []}
        allow = [{"name": h2.WG_A, "transport": "wireguard", "path_kind": "direct",
                  "profile": "DIRECT-WG", "generation": "g1", "active_endpoint": "198.51.100.10:2408"}]
        cfg, _, _, exe, _ = _make_config(self.tmp, behavior, allowlist=allow, config_name="cached.json",
                                         db_name="cachedstate/w.sqlite3", lock_name="cachedstate/l.lock")
        mcfg = cfg.maintenance
        snap = {"entry": cfg.allowlist[0], "health_state": "DEGRADED", "generation_uid": 1,
                "generation_known": True, "ambiguous": False,
                "effective_active_endpoint": "198.51.100.10:2408"}
        def cand(cid, endpoint):
            return {"candidate_id": cid, "instance_id": cfg.instance_id, "profile": "DIRECT-WG",
                    "transport": "wireguard", "path_kind": "direct", "proto": "wg", "source": "scout",
                    "first_seen_ns": BASE, "last_seen_ns": BASE, "fresh_until_ns": BASE + 3600 * SEC,
                    "last_verified_ns": BASE, "verification_attempts": 1, "verification_successes": 1,
                    "verification_failures": 0, "qualification": "TUNNEL_VERIFIED", "suitability": "SUITABLE",
                    "reasons": ["REPEATED_TUNNEL_VERIFICATION_PASSED"], "reasons_json": "[]",
                    "generation_ref": 1, "updated_at_ns": BASE, "endpoint": endpoint}
        cmap = {"curr": cand("curr", "198.51.100.10:2408"),
                "otherport": cand("otherport", "198.51.100.10:2409")}
        plan, _ = _plan_for_failure(cfg, mcfg, exe, snap, cmap, BASE)
        self.assertEqual(plan["status"], "PLAN_READY")
        self.assertEqual(plan["candidate_id"], "otherport")
        self.assertEqual(cmap["curr"]["suitability"], "REJECTED")
        self.assertIn("CURRENT_ENDPOINT", cmap["curr"]["reasons"])
        self.assertEqual(cmap["otherport"]["suitability"], "SUITABLE")


class IsolatedQualificationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wem-07a-q-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _run(self, cfg_path, extra=None):
        return base_helpers.run_cli(["scout", "qualify", "--config", cfg_path, "--json"] + list(extra or []))

    def test_cli_qualification_success_and_isolated_from_production(self):
        behavior = {"discover_working": [CANDIDATE], "verify_modes": {CANDIDATE: "ok"},
                    "verify_default": "fail_exit1"}
        cfg, _, path, _, log = _make_config(self.tmp, behavior)
        prod_dict = h2.make_config(self.tmp, mode="mock", instance_id="synthetic-instance",
                                   db_name="prod/state.sqlite3", lock_name="prod/lock", config_name="prod.json")
        prod_path = h2.write_json(self.tmp, "prod.json", prod_dict)
        prod_db = prod_dict["storage"]["db_path"]
        conn = storage.open_db(prod_db, readonly=False, create_parent=True)
        with storage.write_transaction(conn):
            storage.insert_maintenance_run(conn, BASE, BASE, "BASELINE", "DRY_RUN", "fp", None)
        storage.close_db(conn)
        with open(prod_db, "rb") as fh:
            before = hashlib.sha256(fh.read()).hexdigest()
        code, out, err = self._run(path, ["--production-config", prod_path])
        self.assertEqual(code, 0, err)
        rep = json.loads(out)
        self.assertEqual(rep["mode"], "QUALIFICATION_ONLY")
        self.assertTrue(rep["qualification_only"])
        self.assertFalse(rep["plan_apply_allowed"])
        self.assertFalse(rep["automatic_changes_allowed"])
        self.assertFalse(rep["production_qualified"])
        self.assertEqual(rep["outcome"], "PLAN_READY_QUALIFICATION_ONLY")
        self.assertEqual(rep["plan"]["status"], "PLAN_READY")
        self.assertEqual(rep["plan"]["mode"], "QUALIFICATION_ONLY")
        self.assertFalse(rep["plan"]["plan_apply_allowed"])
        self.assertEqual(rep["budget"]["subprocesses_used"], 3)
        self.assertNotIn("SYNTH-ACCOUNT-SENTINEL", out + err)
        with open(prod_db, "rb") as fh:
            after = hashlib.sha256(fh.read()).hexdigest()
        self.assertEqual(before, after)
        qconn = storage.open_db(cfg.storage.db_path, readonly=True)
        try:
            self.assertEqual(storage.count_table(qconn, "candidates"), 1)
            self.assertEqual(storage.count_table(qconn, "maintenance_transactions"), 0)
            self.assertEqual(storage.count_table(qconn, "maintenance_state"), 0)
            self.assertEqual(storage.count_table(qconn, "proxy_generations"), 0)
            run = qconn.execute("SELECT mode, outcome FROM maintenance_runs").fetchone()
            self.assertEqual(run[0], "QUALIFICATION_ONLY")
        finally:
            storage.close_db(qconn)
        self.assertEqual(len(_calls(log)), 3)

    def test_diagnostic_never_calls_transaction_apply_or_broker(self):
        behavior = {"discover_working": [CANDIDATE], "verify_modes": {CANDIDATE: "ok"}}
        cfg, _, path, _, _ = _make_config(self.tmp, behavior, config_name="no-tx.json",
                                          db_name="notx/q.sqlite3", lock_name="notx/q.lock")
        with mock.patch("wem.transaction.run_maintenance_transaction",
                        side_effect=AssertionError("transaction called")) as tx_patch, \
             mock.patch("wem.config_broker.ConfigBrokerClient.request",
                        side_effect=AssertionError("broker called")) as broker_patch:
            code, out, err = self._run(path)
        self.assertEqual(code, 0, err)
        tx_patch.assert_not_called()
        broker_patch.assert_not_called()
        qconn = storage.open_db(cfg.storage.db_path, readonly=True)
        try:
            self.assertEqual(storage.count_table(qconn, "maintenance_transactions"), 0)
            self.assertEqual(storage.count_table(qconn, "proxy_generations"), 0)
            self.assertEqual(storage.count_table(qconn, "maintenance_state"), 0)
        finally:
            storage.close_db(qconn)

    def test_only_current_endpoint_available_results_in_no_action(self):
        behavior = {"discover_working": ["198.51.100.10:2408"], "verify_default": "ok"}
        allow = [{"name": h2.WG_A, "transport": "wireguard", "path_kind": "direct",
                  "profile": "DIRECT-WG", "generation": "g1", "active_endpoint": "198.51.100.10:2408"}]
        cfg, _, path, _, log = _make_config(self.tmp, behavior, allowlist=allow)
        code, out, err = self._run(path)
        self.assertEqual(code, 0, err)
        rep = json.loads(out)
        self.assertEqual(rep["outcome"], "NO_ACTION")
        self.assertEqual(rep["plan"]["status"], "NO_ACTION")
        self.assertIn("CURRENT_ENDPOINT", rep["plan"]["reason_codes"])
        calls = _calls(log)
        self.assertEqual(len(calls), 1)  # discovery only; excluded candidate is not verified
        self.assertTrue(any(c.get("reasons") == ["CURRENT_ENDPOINT"] for c in rep["candidates"]))

    def test_current_endpoint_excluded_before_verification(self):
        behavior = {"discover_working": ["198.51.100.10:2408", CANDIDATE2],
                    "verify_modes": {CANDIDATE2: "ok"}, "verify_default": "ok"}
        allow = [{"name": h2.WG_A, "transport": "wireguard", "path_kind": "direct",
                  "profile": "DIRECT-WG", "generation": "g1", "active_endpoint": "198.51.100.10:2408"}]
        cfg, _, path, _, log = _make_config(self.tmp, behavior, allowlist=allow)
        code, out, err = self._run(path)
        self.assertEqual(code, 0, err)
        rep = json.loads(out)
        self.assertEqual(rep["plan"]["status"], "PLAN_READY")
        self.assertEqual(rep["plan"]["candidate_id"],
                         next(c["candidate_id"] for c in rep["candidates"] if c["endpoint"] == CANDIDATE2))
        calls = _calls(log)
        self.assertEqual(len(calls), 3)
        self.assertIn("198.51.100.10,198.51.100.20", calls[0])
        self.assertNotIn("198.51.100.10 -port", calls[1])
        self.assertNotIn("198.51.100.10 -port", calls[2])
        self.assertIn("198.51.100.20", calls[1])

    def test_subprocess_budget_enforced_and_fails_closed(self):
        behavior = {"discover_working": [CANDIDATE], "verify_modes": {CANDIDATE: "ok"}}
        cfg, _, path, _, log = _make_config(self.tmp, behavior, qual={
            "max_subprocesses": 2, "max_repeats": 2})
        code, out, err = self._run(path)
        self.assertEqual(code, 3, err)
        rep = json.loads(out)
        self.assertEqual(rep["outcome"], "BLOCKED")
        self.assertEqual(rep["plan"]["status"], "BLOCKED")
        self.assertIn("SUBPROCESS_BUDGET_EXHAUSTED", rep["plan"]["reason_codes"])
        self.assertEqual(rep["budget"]["subprocesses_used"], 2)
        self.assertEqual(len(_calls(log)), 2)

    def test_verification_candidate_limit_enforced(self):
        behavior = {"discover_working": [CANDIDATE, CANDIDATE2], "verify_default": "ok"}
        cfg, _, path, _, log = _make_config(self.tmp, behavior, qual={
            "max_verification_candidates": 1, "max_repeats": 1})
        code, out, err = self._run(path)
        self.assertEqual(code, 0, err)
        rep = json.loads(out)
        self.assertEqual(len(_calls(log)), 2)
        self.assertTrue(any("VERIFICATION_CANDIDATE_LIMIT" in c["reasons"] for c in rep["candidates"]))

    def test_process_timeout_enforced(self):
        behavior = {"discovery_sleep": 3}
        cfg, _, path, _, log = _make_config(self.tmp, behavior, qual={"process_timeout_s": 1})
        t0 = time.monotonic()
        code, out, err = self._run(path)
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 2.5)
        self.assertEqual(code, 3, err)
        rep = json.loads(out)
        self.assertEqual(rep["outcome"], "BLOCKED")
        self.assertIn("SCOUT_TIMEOUT", rep["plan"]["reason_codes"])
        self.assertEqual(len(_calls(log)), 1)

    def test_cycle_budget_clock_enforced(self):
        from wem.config import QualificationConfig
        q = QualificationConfig(targets=("198.51.100.10",), ports=(2408,), max_subprocesses=4, cycle_time_budget_s=5)
        now = [100.0]
        b = _Budget(q, clock=lambda: now[0])
        self.assertEqual(b.consume("discovery"), 5.0)
        now[0] = 106.0
        with self.assertRaises(_BudgetStop) as ctx:
            b.consume("verification")
        self.assertEqual(ctx.exception.code, "CYCLE_TIME_BUDGET_EXHAUSTED")

    def test_no_orphan_processes_and_secret_redaction(self):
        pid_file = os.path.join(self.tmp, "child.pid")
        behavior = {"discover_working": [CANDIDATE], "spawn_child": True,
                    "pid_file": pid_file, "verify_modes": {CANDIDATE: "ok"}}
        cfg, _, path, _, log = _make_config(self.tmp, behavior, qual={
            "max_subprocesses": 4, "max_repeats": 1})
        code, out, err = self._run(path)
        self.assertNotIn("SYNTH-ACCOUNT-SENTINEL", out + err)
        self.assertTrue(os.path.isfile(pid_file))
        with open(pid_file, encoding="utf-8") as fh:
            pid = int(fh.read().strip())
        time.sleep(0.2)
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)
        self.assertEqual(code, 0, err)

    def test_production_storage_collision_rejected(self):
        behavior = {"discover_working": []}
        prod_dict = h2.make_config(self.tmp, mode="mock", instance_id="synthetic-instance",
                                   db_name="shared/state.sqlite3", lock_name="shared/lock", config_name="prod.json")
        os.makedirs(os.path.join(self.tmp, "shared"), mode=0o700, exist_ok=True)
        prod_path = h2.write_json(self.tmp, "prod.json", prod_dict)
        cfg, _, path, _, _ = _make_config(self.tmp, behavior, qual={
            "targets": ["198.51.100.10", "198.51.100.20"]},
            db_name="shared/state.sqlite3", lock_name="shared/qual.lock", config_name="q.json")
        code, out, err = self._run(path, ["--production-config", prod_path])
        self.assertEqual(code, 2)
        self.assertIn("QUALIFICATION_PRODUCTION_COLLISION", out + err)

    def test_symlink_path_alias_rejected(self):
        behavior = {"discover_working": []}
        target_dir = os.path.join(self.tmp, "real")
        os.makedirs(target_dir, mode=0o700)
        link = os.path.join(self.tmp, "link")
        os.symlink(target_dir, link)
        cfg, _, path, _, _ = _make_config(self.tmp, behavior, db_name="link/q.sqlite3", lock_name="link/q.lock")
        code, out, err = self._run(path)
        self.assertEqual(code, 2)
        self.assertIn("SYMLINK", out + err)

    def test_qualification_example_config_valid(self):
        root = os.path.dirname(os.path.dirname(__file__))
        cfg = load_config(os.path.join(root, "examples", "wem_config_qualification_synthetic.json"))
        self.assertEqual(cfg.mihomo.mode, "mock")
        self.assertEqual(cfg.mihomo.secret_ref_type, "none")
        self.assertIsNone(cfg.transaction)
        self.assertEqual(cfg.qualification.mode, "QUALIFICATION_ONLY")
        self.assertEqual(cfg.qualification.ports, (2408,))
        self.assertLessEqual(cfg.qualification.max_targets, 4)

    def test_transaction_and_broker_section_rejected(self):
        behavior = {"discover_working": []}
        cfg, cfg_dict, path, _, _ = _make_config(self.tmp, behavior)
        cfg_dict["transaction"] = {
            "config_path": os.path.join(self.tmp, "synthetic.yaml"),
            "proxy_name": h2.WG_A, "backup_dir": os.path.join(self.tmp, "backups"),
            "broker_socket": os.path.join(self.tmp, "broker.sock"),
        }
        path = h2.write_json(self.tmp, "qual-tx.json", cfg_dict)
        code, out, err = self._run(path)
        self.assertEqual(code, 2)
        self.assertIn("QUALIFICATION_TRANSACTION_FORBIDDEN", out + err)


if __name__ == "__main__":
    unittest.main()
