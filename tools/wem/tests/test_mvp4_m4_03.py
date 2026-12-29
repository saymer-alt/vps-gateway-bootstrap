"""WEM-M4-03 tests: privileged config broker, full chain orchestration, cycle budget."""
import hashlib
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest

import helpers_m2 as h2
import helpers_m4 as h4
from wem import storage
from wem.apply_adapter import BrokerConfigAdapter
from wem.config import ConfigError, load_config, validate_config_data
from wem.config_broker import ConfigBrokerClient, ConfigBrokerServer, load_broker_config
from wem.maintenance import (
    _bounded_timeout,
    _plan_for_failure,
    effective_active_endpoint,
    run_maintenance_dry_run,
)
from wem.models import CrashSimulated, TransactionError
from wem.transaction import recover_transactions, run_maintenance_transaction
from wem.yaml_config import parse_yaml_strict, semantic_diff

SEC = h4.SEC
BASE = h4.BASE
CURRENT_ENDPOINT = "198.51.100.1:2408"
CANDIDATE_IP = "198.51.100.10"
CANDIDATE_PORT = 2409
CANDIDATE_ENDPOINT = "198.51.100.10:2409"


def make_rich_scout(tmpdir, candidate_ip=CANDIDATE_IP, candidate_port=CANDIDATE_PORT,
                    fail_targets=(), name="rich_scout.py"):
    """Fake WARPScout: logs argv, fails selected targets, verifies candidate, discovers candidate."""
    path = os.path.join(tmpdir, name)
    template = '''#!__PYTHON__
import json, os, sys
base = os.path.dirname(os.path.abspath(__file__))
try:
    with open(os.path.join(base, "scout.calls"), "a") as fh:
        fh.write(" ".join(sys.argv[1:]) + "\\n")
except OSError:
    pass
args = sys.argv[1:]
if not args or args[0] != "scan":
    sys.exit(2)
cand_ip = __CAND_IP__
cand_port = __CAND_PORT__
fail_targets = __FAIL_TARGETS__
schema = "https://raw.githubusercontent.com/vernette/warpscout/master/schema/warpscout-v1.schema.json"
def ep(ip, port):
    return {
        "endpoint": ip + ":" + str(port), "ip": ip, "port": port,
        "seen_as": "SE", "node": "ARN", "node_city": "Stockholm", "node_country": "SE",
        "ping_ms": 20.0, "tun_ping_ms": 25.0, "loss_pct": 0.0,
        "speed_mbps": None, "measured": True, "torn": False,
    }
def result(working):
    return {"$schema": schema, "version": 1, "proto": "wg", "total": 1,
            "working_count": len(working),
            "best": working[0]["endpoint"] if working else None,
            "picks": list(working), "working": list(working), "torn": []}
if "-target" in args:
    ti = args.index("-target")
    pi = args.index("-port")
    target = args[ti + 1] + ":" + args[pi + 1]
    if target in fail_targets:
        print(json.dumps(result([])))
    elif args[ti + 1] == cand_ip and int(args[pi + 1]) == cand_port:
        print(json.dumps(result([ep(cand_ip, cand_port)])))
    else:
        print(json.dumps(result([])))
else:
    print(json.dumps(result([ep(cand_ip, cand_port)])))
'''
    text = (template.replace("__PYTHON__", sys.executable)
            .replace("__CAND_IP__", repr(candidate_ip))
            .replace("__CAND_PORT__", str(int(candidate_port)))
            .replace("__FAIL_TARGETS__", repr(list(fail_targets))))
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    os.chmod(path, 0o700)
    return path


def read_calls(tmpdir):
    path = os.path.join(tmpdir, "scout.calls")
    if not os.path.isfile(path):
        return []
    with open(path, "r", encoding="utf-8") as fh:
        return [line.strip() for line in fh.read().splitlines() if line.strip()]


class BrokerHarness:
    def __init__(self, tmpdir, yaml_text=None, owner_uid=None, owner_gid=None,
                 allowed_uid=None, proxy_name="WG-A", mode=0o600):
        self.tmp = tmpdir
        self.yaml_path = h4.write_yaml(tmpdir, name="broker-config.yaml", text=yaml_text, mode=mode)
        self.backup_dir = os.path.join(tmpdir, "broker-backups")
        self.socket_path = os.path.join(tmpdir, "broker.sock")
        self.cfg = {
            "schema_version": 1,
            "socket_path": self.socket_path,
            "socket_mode": 0o660,
            "socket_group": None,
            "allowed_uid": os.getuid() if allowed_uid is None else allowed_uid,
            "config_path": self.yaml_path,
            "proxy_name": proxy_name,
            "backup_dir": self.backup_dir,
            "owner_uid": os.geteuid() if owner_uid is None else owner_uid,
            "owner_gid": os.getegid() if owner_gid is None else owner_gid,
            "max_config_bytes": 4194304,
        }
        self.server = ConfigBrokerServer(self.cfg)
        self.server.bind()
        self.thread = threading.Thread(target=self.server.serve_forever)
        self.thread.daemon = True
        self.thread.start()
        self.client = ConfigBrokerClient(self.socket_path, timeout_s=5.0)

    def close(self):
        self.server.stop()
        try:
            self.server.close()
        except Exception:
            pass
        self.thread.join(timeout=3)
        try:
            os.unlink(self.socket_path)
        except OSError:
            pass


class ConfigBrokerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wem-m4-03-broker-")
        self.harnesses = []
        self.servers = []

    def tearDown(self):
        for h in self.harnesses:
            h.close()
        for s in self.servers:
            s.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _harness(self, subdir, **kwargs):
        d = os.path.join(self.tmp, subdir)
        os.makedirs(d, 0o700)
        h = BrokerHarness(d, **kwargs)
        self.harnesses.append(h)
        return h

    def test_preview_backup_apply_restore_cas_and_no_secrets(self):
        h = self._harness("flow")
        original_bytes = h4.read_bytes(h.yaml_path)
        original_sha = hashlib.sha256(original_bytes).hexdigest()
        status = h.client.request({"op": "status"})
        self.assertEqual(status["config_path"], h.yaml_path)
        self.assertEqual(status["proxy_name"], "WG-A")
        self.assertEqual(status["sha256"], original_sha)
        self.assertEqual(status["mode"], 0o600)
        self.assertNotIn(h4.SENTINELS[0], json.dumps(status))
        preview = h.client.request({"op": "preview", "proxy_name": "WG-A",
                                    "server": CANDIDATE_IP, "port": CANDIDATE_PORT})
        self.assertEqual(preview["original_sha256"], original_sha)
        self.assertEqual(sorted(preview["diff_paths"]), ["proxies[0].port", "proxies[0].server"])
        self.assertEqual(h4.read_bytes(h.yaml_path), original_bytes)
        self.assertNotIn(h4.SENTINELS[0], json.dumps(preview))
        backup = h.client.request({"op": "backup", "tx_key": "42", "expected_sha256": original_sha})
        self.assertEqual(backup["backup_sha256"], original_sha)
        self.assertTrue(os.path.isfile(backup["backup_path"]))
        self.assertEqual(os.stat(backup["backup_path"]).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(h.backup_dir).st_mode & 0o777, 0o700)
        applied = h.client.request({
            "op": "apply", "tx_key": "42", "proxy_name": "WG-A",
            "server": CANDIDATE_IP, "port": CANDIDATE_PORT, "expected_sha256": original_sha})
        self.assertEqual(applied["candidate_sha256"], preview["candidate_sha256"])
        self.assertNotIn(h4.SENTINELS[0], json.dumps(applied))
        new_text = h4.read_text(h.yaml_path)
        _r1, d1 = parse_yaml_strict(original_bytes.decode("utf-8"))
        _r2, d2 = parse_yaml_strict(new_text)
        self.assertEqual(set(semantic_diff(d1, d2)), {("proxies", 0, "server"), ("proxies", 0, "port")})
        self.assertEqual(d2["proxies"][0]["server"], CANDIDATE_IP)
        self.assertEqual(d2["proxies"][0]["port"], CANDIDATE_PORT)
        self.assertEqual(os.stat(h.yaml_path).st_mode & 0o777, 0o600)
        self.assertIn("SYNTH-PRIVATE-KEY-SENTINEL-WEM-M4", new_text)
        self.assertEqual(h.client.request({"op": "read_sha"})["sha256"], applied["candidate_sha256"])
        # Restore requires one of the allowed current hashes (CAS gate).
        with self.assertRaises(TransactionError) as ctx:
            h.client.request({"op": "restore", "backup_path": backup["backup_path"],
                              "original_sha256": original_sha, "allowed_current_sha256": ["0" * 64]})
        self.assertEqual(ctx.exception.code, "CONFIG_CHANGED_EXTERNALLY")
        restored = h.client.request({
            "op": "restore", "backup_path": backup["backup_path"], "original_sha256": original_sha,
            "allowed_current_sha256": [applied["candidate_sha256"], original_sha]})
        self.assertEqual(restored["restored_sha256"], original_sha)
        self.assertEqual(h4.read_bytes(h.yaml_path), original_bytes)

    def test_external_edit_cas_missing_backup_traversal_and_errors(self):
        h = self._harness("cas")
        original_sha = h4.file_sha(h.yaml_path)
        preview = h.client.request({"op": "preview", "proxy_name": "WG-A",
                                    "server": CANDIDATE_IP, "port": CANDIDATE_PORT})
        # Apply without a durable backup is refused.
        with self.assertRaises(TransactionError) as ctx:
            h.client.request({"op": "apply", "tx_key": "7", "proxy_name": "WG-A",
                              "server": CANDIDATE_IP, "port": CANDIDATE_PORT,
                              "expected_sha256": original_sha})
        self.assertEqual(ctx.exception.code, "ROLLBACK_BACKUP_MISSING")
        backup = h.client.request({"op": "backup", "tx_key": "7", "expected_sha256": original_sha})
        # External edit between backup and apply must not be overwritten.
        external = h4.make_yaml_text(server="203.0.113.77")
        h4.write_yaml(h.tmp, name="broker-config.yaml", text=external, mode=0o600)
        with self.assertRaises(TransactionError) as ctx:
            h.client.request({"op": "apply", "tx_key": "7", "proxy_name": "WG-A",
                              "server": CANDIDATE_IP, "port": CANDIDATE_PORT,
                              "expected_sha256": original_sha})
        self.assertEqual(ctx.exception.code, "CONFIG_CHANGED_EXTERNALLY")
        self.assertEqual(h4.read_text(h.yaml_path), external)
        # Traversal / wrong fields are refused.
        with self.assertRaises(TransactionError) as ctx:
            h.client.request({"op": "restore", "backup_path": "/etc/passwd",
                              "original_sha256": original_sha, "allowed_current_sha256": [original_sha]})
        self.assertEqual(ctx.exception.code, "ROLLBACK_BACKUP_MISSING")
        with self.assertRaises(TransactionError) as ctx:
            h.client.request({"op": "restore", "backup_path": os.path.join(h.backup_dir, "..", "x.bak"),
                              "original_sha256": original_sha, "allowed_current_sha256": [original_sha]})
        self.assertEqual(ctx.exception.code, "ROLLBACK_BACKUP_MISSING")
        with self.assertRaises(TransactionError) as ctx:
            h.client.request({"op": "preview", "proxy_name": "OTHER",
                              "server": CANDIDATE_IP, "port": CANDIDATE_PORT})
        self.assertEqual(ctx.exception.code, "BROKER_TARGET_MISMATCH")
        with self.assertRaises(TransactionError) as ctx:
            h.client.request({"op": "unknown"})
        self.assertEqual(ctx.exception.code, "BROKER_UNKNOWN_OPERATION")
        with self.assertRaises(TransactionError) as ctx:
            h.client.request({"op": "backup", "tx_key": "8", "expected_sha256": "short"})
        self.assertEqual(ctx.exception.code, "BROKER_REQUEST_INVALID")
        self.assertTrue(backup["backup_path"].endswith("tx-7.yaml.bak"))

    def test_peer_uid_is_enforced(self):
        h = self._harness("peer", allowed_uid=os.getuid() + 1)
        with self.assertRaises(TransactionError) as ctx:
            h.client.request({"op": "status"})
        self.assertEqual(ctx.exception.code, "BROKER_PEER_DENIED")

    def test_broker_auto_commit_rollback_and_recovery(self):
        # Commit through the broker adapter (WEM never reads the config file).
        d = os.path.join(self.tmp, "auto-commit")
        os.makedirs(d, 0o700)
        yaml_path = h4.write_yaml(d, mode=0o600)
        server = h4.ActiveMihomoServer(initial_sha=h4.file_sha(yaml_path))
        self.servers.append(server)
        h = BrokerHarness(os.path.join(d, "broker"), yaml_text=None)
        self.harnesses.append(h)
        # Broker serves its own yaml file path; point WEM to it via a second harness config.
        # Build WEM config with the harness paths.
        cfg_dict = h4.make_auto_config(
            d, server.port, h.yaml_path,
            allowlist=[{"name": "WG-A", "transport": "wireguard", "path_kind": "direct",
                        "profile": "DIRECT-WG", "generation": "g1",
                        "active_endpoint": CURRENT_ENDPOINT}])
        cfg_dict["transaction"]["broker_socket"] = h.socket_path
        cfg_path = h4.write_config(d, cfg_dict)
        cfg = load_config(cfg_path)
        h4.seed_failed_proxy(cfg, BASE, endpoint=CANDIDATE_ENDPOINT)
        original_bytes = h4.read_bytes(h.yaml_path)
        r = run_maintenance_transaction(cfg, now_ns=BASE)
        self.assertEqual(r["outcome"], "COMMITTED", r)
        self.assertEqual(r["exit_code"], 0)
        j = h4.read_transactions(cfg)
        tx = j["transactions"][-1]
        self.assertEqual(tx["stage"], "COMMITTED")
        self.assertEqual(os.path.dirname(tx["backup_path"]), h.backup_dir)
        self.assertEqual(os.stat(tx["backup_path"]).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(h.yaml_path).st_mode & 0o777, 0o600)
        new_text = h4.read_text(h.yaml_path)
        self.assertIn(CANDIDATE_IP, new_text)
        self.assertNotIn(h4.SENTINELS[0], json.dumps(r, sort_keys=True))
        self.assertNotIn(h4.SENTINELS[0], json.dumps(j, sort_keys=True))
        self.assertNotEqual(h4.read_bytes(h.yaml_path), original_bytes)
        self.assertTrue(any(q["method"] == "PUT" and q["path"] == "/configs" for q in server.requests))

        # Rollback through the broker adapter.
        d2 = os.path.join(self.tmp, "auto-rollback")
        os.makedirs(d2, 0o700)
        yaml2 = h4.write_yaml(d2, mode=0o600)
        server2 = h4.ActiveMihomoServer(initial_sha=h4.file_sha(yaml2), functional_mode="fail")
        self.servers.append(server2)
        h2b = BrokerHarness(os.path.join(d2, "broker"))
        self.harnesses.append(h2b)
        cfg_dict2 = h4.make_auto_config(
            d2, server2.port, h2b.yaml_path,
            allowlist=[{"name": "WG-A", "transport": "wireguard", "path_kind": "direct",
                        "profile": "DIRECT-WG", "generation": "g1",
                        "active_endpoint": CURRENT_ENDPOINT}])
        cfg_dict2["transaction"]["broker_socket"] = h2b.socket_path
        cfg2 = load_config(h4.write_config(d2, cfg_dict2))
        h4.seed_failed_proxy(cfg2, BASE, endpoint=CANDIDATE_ENDPOINT)
        before2 = h4.read_bytes(h2b.yaml_path)
        r2 = run_maintenance_transaction(cfg2, now_ns=BASE)
        self.assertEqual(r2["outcome"], "ROLLED_BACK", r2)
        self.assertEqual(h4.read_bytes(h2b.yaml_path), before2)
        self.assertEqual(h4.read_transactions(cfg2)["transactions"][-1]["stage"], "ROLLED_BACK")

        # Crash recovery through the broker adapter.
        d3 = os.path.join(self.tmp, "auto-recovery")
        os.makedirs(d3, 0o700)
        yaml3 = h4.write_yaml(d3, mode=0o600)
        server3 = h4.ActiveMihomoServer(initial_sha=h4.file_sha(yaml3))
        self.servers.append(server3)
        h3 = BrokerHarness(os.path.join(d3, "broker"))
        self.harnesses.append(h3)
        cfg_dict3 = h4.make_auto_config(
            d3, server3.port, h3.yaml_path,
            allowlist=[{"name": "WG-A", "transport": "wireguard", "path_kind": "direct",
                        "profile": "DIRECT-WG", "generation": "g1",
                        "active_endpoint": CURRENT_ENDPOINT}])
        cfg_dict3["transaction"]["broker_socket"] = h3.socket_path
        cfg3 = load_config(h4.write_config(d3, cfg_dict3))
        h4.seed_failed_proxy(cfg3, BASE, endpoint=CANDIDATE_ENDPOINT)
        before3 = h4.read_bytes(h3.yaml_path)

        def hook(name):
            if name == "after_apply_write":
                raise CrashSimulated(name)

        with self.assertRaises(CrashSimulated):
            run_maintenance_transaction(cfg3, now_ns=BASE, crash_hook=hook)
        self.assertNotEqual(h4.read_bytes(h3.yaml_path), before3)
        rec = recover_transactions(cfg3, now_ns=BASE + 5 * SEC)
        self.assertEqual(rec["outcome"], "RECOVERED", rec)
        self.assertEqual(h4.read_bytes(h3.yaml_path), before3)

    def test_broker_config_validation_and_adapter_status_mismatch(self):
        example = os.path.join(os.path.dirname(os.path.dirname(__file__)), "examples",
                               "wem_broker_v1_synthetic.json")
        cfg = load_broker_config(example, require_root_owner=False)
        self.assertEqual(cfg["allowed_uid"], 999)
        self.assertEqual(cfg["socket_path"], "/run/wem/config-broker.sock")
        bad = os.path.join(self.tmp, "bad-broker.json")
        with open(bad, "w", encoding="utf-8") as fh:
            json.dump({"schema_version": 1, "unknown": True}, fh)
        with self.assertRaises(TransactionError) as ctx:
            load_broker_config(bad, require_root_owner=False)
        self.assertEqual(ctx.exception.code, "BROKER_CONFIG_INVALID")
        d = os.path.join(self.tmp, "mismatch")
        os.makedirs(d, 0o700)
        h = BrokerHarness(d)
        self.harnesses.append(h)
        cfg_dict = h4.make_auto_config(
            d, 9090, h.yaml_path,
            allowlist=[{"name": "WG-A", "transport": "wireguard", "path_kind": "direct",
                        "profile": "DIRECT-WG", "generation": "g1",
                        "active_endpoint": CURRENT_ENDPOINT}],
            config_name="cfg-mismatch.json")
        cfg_dict["transaction"]["broker_socket"] = h.socket_path
        cfg_dict["transaction"]["proxy_name"] = "WG-B"
        # config validation rejects because WG-B is not in allowlist; build direct mismatch instead:
        cfg_dict2 = h4.make_auto_config(
            d, 9090, h.yaml_path,
            allowlist=[{"name": "WG-A", "transport": "wireguard", "path_kind": "direct",
                        "profile": "DIRECT-WG", "generation": "g1",
                        "active_endpoint": CURRENT_ENDPOINT},
                       {"name": "WG-B", "transport": "wireguard", "path_kind": "direct",
                        "profile": "DIRECT-WG", "generation": "g1",
                        "active_endpoint": "198.51.100.2:2408"}],
            config_name="cfg-mismatch2.json")
        cfg_dict2["transaction"]["broker_socket"] = h.socket_path
        cfg_dict2["transaction"]["proxy_name"] = "WG-B"
        cfg_obj = validate_config_data(cfg_dict2)
        with self.assertRaises(TransactionError) as ctx:
            BrokerConfigAdapter(cfg_obj, allow_network=False)
        self.assertEqual(ctx.exception.code, "BROKER_CONFIG_MISMATCH")


class FullChainTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wem-m4-03-chain-")
        self.servers = []

    def tearDown(self):
        for s in self.servers:
            s.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _case(self, sub, server_kwargs=None, fail_targets=(CURRENT_ENDPOINT,),
              maintenance_overrides=None, mode="AUTO_MAINTENANCE"):
        d = os.path.join(self.tmp, sub)
        os.makedirs(d, 0o700)
        yaml_path = h4.write_yaml(d)
        kwargs = dict(server_kwargs or {})
        kwargs.setdefault("initial_sha", h4.file_sha(yaml_path))
        server = h4.ActiveMihomoServer(**kwargs)
        self.servers.append(server)
        maint = {
            "active_failure_repeats": 2,
            "cycle_time_budget_s": 60,
            "sustained_failure_min_duration_s": 1,
            "sustained_failure_min_windows": 1,
            "common_failure_min_proxies": 2,
        }
        if maintenance_overrides:
            maint.update(maintenance_overrides)
        allow = [{"name": h2.WG_A, "transport": "wireguard", "path_kind": "direct",
                  "profile": "DIRECT-WG", "generation": "g1",
                  "active_endpoint": CURRENT_ENDPOINT}]
        cfg_dict = h4.make_auto_config(
            d, server.port, yaml_path, mode=mode, allowlist=allow, maintenance=maint)
        rich = make_rich_scout(d, fail_targets=fail_targets)
        cfg_dict["maintenance"]["scout_executable"] = rich
        cfg_path = h4.write_config(d, cfg_dict)
        cfg = load_config(cfg_path)
        h4.seed_failed_proxy(cfg, BASE, endpoint=CANDIDATE_ENDPOINT, candidate=False,
                             prev_state="MONITORING")
        conn = storage.open_db(cfg.storage.db_path, readonly=False)
        try:
            with storage.write_transaction(conn):
                conn.execute(
                    "UPDATE maintenance_state SET failure_start_ns=?, failure_windows=0 "
                    "WHERE instance_id=? AND proxy_name=?",
                    (BASE - 100 * SEC, cfg.instance_id, h2.WG_A))
        finally:
            storage.close_db(conn)
        return cfg, server, yaml_path, d

    def _assert_no_secrets(self, obj):
        text = json.dumps(obj, sort_keys=True)
        for sentinel in h4.SENTINELS:
            self.assertNotIn(sentinel, text)

    def test_full_chain_detection_confirmation_discovery_qualification_plan_apply_verify_commit(self):
        cfg, server, yaml_path, d = self._case("commit")
        original_bytes = h4.read_bytes(yaml_path)
        r = run_maintenance_transaction(cfg, now_ns=BASE)
        self.assertEqual(r["outcome"], "COMMITTED", r)
        self.assertEqual(r["exit_code"], 0)
        new_text = h4.read_text(yaml_path)
        _r1, d1 = parse_yaml_strict(original_bytes.decode("utf-8"))
        _r2, d2 = parse_yaml_strict(new_text)
        self.assertEqual(set(semantic_diff(d1, d2)), {("proxies", 0, "server"), ("proxies", 0, "port")})
        self.assertEqual(d2["proxies"][0]["server"], CANDIDATE_IP)
        self.assertEqual(d2["proxies"][0]["port"], CANDIDATE_PORT)
        calls = read_calls(d)
        self.assertEqual(len(calls), 5, calls)
        self.assertIn("-target %s -port 2408" % "198.51.100.1", calls[0])
        self.assertIn("-target %s -port 2408" % "198.51.100.1", calls[1])
        self.assertNotIn("-target", calls[2])
        self.assertIn("-target %s -port 2409" % CANDIDATE_IP, calls[3])
        self.assertIn("-target %s -port 2409" % CANDIDATE_IP, calls[4])
        j = h4.read_transactions(cfg)
        stages = [e["stage"] for e in j["events"]]
        for needle in ("PREPARED", "BACKUP_CREATED", "APPLY_REQUESTED", "APPLIED",
                       "VERIFYING", "RELOAD_ACK", "FUNCTIONAL_VERIFIED", "COMMITTED"):
            self.assertIn(needle, stages)
        self.assertTrue(any(q["method"] == "PUT" and q["path"] == "/configs" for q in server.requests))
        self.assertTrue(any("/proxies/WG-A/delay" in q["path"] for q in server.requests))
        conn = storage.open_db(cfg.storage.db_path, readonly=True)
        try:
            cand = conn.execute(
                "SELECT * FROM candidates WHERE endpoint=?", (CANDIDATE_ENDPOINT,)).fetchone()
            self.assertIsNotNone(cand)
            self.assertEqual(cand["qualification"], "TUNNEL_VERIFIED")
            self.assertEqual(cand["suitability"], "SUITABLE")
            self.assertEqual(cand["verification_attempts"], 2)
            self.assertEqual(cand["verification_successes"], 2)
            ver = [dict(row) for row in conn.execute(
                "SELECT * FROM active_verifications ORDER BY verification_id ASC").fetchall()]
            current_checks = [v for v in ver if v["check_kind"] == "current"]
            cand_checks = [v for v in ver if v["check_kind"] == "candidate"]
            self.assertTrue(current_checks)
            self.assertTrue(all(v["attempts_success"] == 0 and v["success"] == 0 for v in current_checks))
            self.assertEqual(len(cand_checks), 1)
            self.assertEqual(cand_checks[0]["attempts_total"], 2)
            self.assertEqual(cand_checks[0]["attempts_success"], 2)
            self.assertEqual(cand_checks[0]["success"], 1)
            self.assertEqual(effective_active_endpoint(conn, cfg, cfg.allowlist[0]), CANDIDATE_ENDPOINT)
        finally:
            storage.close_db(conn)
        self._assert_no_secrets(r)
        self._assert_no_secrets(j)

    def test_full_chain_rollback_restores_original_and_effective_endpoint(self):
        cfg, server, yaml_path, d = self._case("rollback", server_kwargs={"functional_mode": "fail"})
        original_bytes = h4.read_bytes(yaml_path)
        r = run_maintenance_transaction(cfg, now_ns=BASE)
        self.assertEqual(r["outcome"], "ROLLED_BACK", r)
        self.assertEqual(r["exit_code"], 3)
        self.assertEqual(h4.read_bytes(yaml_path), original_bytes)
        j = h4.read_transactions(cfg)
        stages = [e["stage"] for e in j["events"]]
        self.assertIn("ROLLBACK_STARTED", stages)
        self.assertIn("ROLLED_BACK", stages)
        conn = storage.open_db(cfg.storage.db_path, readonly=True)
        try:
            self.assertEqual(effective_active_endpoint(conn, cfg, cfg.allowlist[0]), CURRENT_ENDPOINT)
        finally:
            storage.close_db(conn)
        self.assertEqual(os.stat(j["transactions"][-1]["backup_path"]).st_mode & 0o777, 0o600)

    def test_confirmation_after_commit_uses_new_endpoint_and_daily_limit_blocks(self):
        cfg, server, yaml_path, d = self._case("continuity", fail_targets=(CURRENT_ENDPOINT,))
        r = run_maintenance_transaction(cfg, now_ns=BASE)
        self.assertEqual(r["outcome"], "COMMITTED", r)
        calls_before = len(read_calls(d))
        # Next cycle: the committed endpoint is now current. Re-arm the fake Scout so
        # the new current endpoint fails confirmation and a fresh candidate is discoverable.
        make_rich_scout(d, candidate_ip="198.51.100.11", candidate_port=2409,
                        fail_targets=(CANDIDATE_ENDPOINT,))
        now2 = BASE + 601 * SEC
        h4.seed_failed_proxy(cfg, now2, endpoint=CANDIDATE_ENDPOINT, candidate=False,
                             prev_state="MONITORING")
        conn = storage.open_db(cfg.storage.db_path, readonly=False)
        try:
            with storage.write_transaction(conn):
                conn.execute(
                    "UPDATE maintenance_state SET failure_start_ns=?, failure_windows=0 "
                    "WHERE instance_id=? AND proxy_name=?",
                    (now2 - 100 * SEC, cfg.instance_id, h2.WG_A))
        finally:
            storage.close_db(conn)
        committed_sha = h4.file_sha(yaml_path)
        r2 = run_maintenance_transaction(cfg, now_ns=now2)
        self.assertEqual(r2["outcome"], "BLOCKED", r2)
        self.assertIn("DAILY_REPLACEMENT_LIMIT", r2["transaction"]["reason_codes"])
        self.assertEqual(h4.file_sha(yaml_path), committed_sha)
        calls_after = read_calls(d)[calls_before:]
        self.assertTrue(calls_after)
        self.assertIn("-target %s -port 2409" % CANDIDATE_IP, calls_after[0])
        self.assertNotIn("-target 198.51.100.1 -port", calls_after[0])

    def test_observation_only_profiles_are_never_planned_or_scanned(self):
        d = os.path.join(self.tmp, "observation-only")
        os.makedirs(d, 0o700)
        yaml_path = h4.write_yaml(d)
        allow = [
            {"name": "WG-A", "transport": "wireguard", "path_kind": "direct",
             "profile": "DIRECT-WG", "generation": "g1", "active_endpoint": CURRENT_ENDPOINT},
            {"name": "WG-AWG", "transport": "wireguard", "path_kind": "direct",
             "profile": "DIRECT-AWG", "generation": "g1", "active_endpoint": "198.51.100.20:2408"},
            {"name": "WG-DIALER", "transport": "wireguard", "path_kind": "nested",
             "profile": "DIALER-WG", "generation": "g1", "active_endpoint": "198.51.100.30:2408"},
        ]
        cfg_dict = h4.make_auto_config(
            d, 9090, yaml_path, mode="DRY_RUN", allowlist=allow,
            maintenance={"active_failure_repeats": 1, "sustained_failure_min_duration_s": 1,
                         "sustained_failure_min_windows": 1})
        rich = make_rich_scout(d, fail_targets=("198.51.100.20:2408", "198.51.100.30:2408"))
        cfg_dict["maintenance"]["scout_executable"] = rich
        cfg = load_config(h4.write_config(d, cfg_dict))
        h4.seed_failed_proxy(cfg, BASE, proxy_name="WG-AWG", profile="DIRECT-AWG",
                             transport="wireguard", path_kind="direct", candidate=False,
                             prev_state="FAILURE_CONFIRMED", endpoint=None)
        h4.seed_failed_proxy(cfg, BASE, proxy_name="WG-DIALER", profile="DIALER-WG",
                             transport="wireguard", path_kind="nested", candidate=False,
                             prev_state="FAILURE_CONFIRMED", endpoint=None)
        r = run_maintenance_dry_run(cfg, now_ns=BASE)
        by_name = {p["name"]: p for p in r["proxies"]}
        self.assertEqual(by_name["WG-AWG"]["maintenance_state"], "UNKNOWN")
        self.assertIn("DIRECT_AWG_REQUIRES_QUALIFICATION", by_name["WG-AWG"]["reason_codes"])
        self.assertIsNone(by_name["WG-AWG"]["plan"])
        self.assertEqual(by_name["WG-DIALER"]["maintenance_state"], "UNKNOWN")
        self.assertIn("NESTED_PATH_OBSERVATION_ONLY", by_name["WG-DIALER"]["reason_codes"])
        self.assertIsNone(by_name["WG-DIALER"]["plan"])
        calls = read_calls(d)
        self.assertFalse(any("198.51.100.20" in c or "198.51.100.30" in c for c in calls))

    def test_cycle_time_budget_stops_planning(self):
        d = os.path.join(self.tmp, "budget")
        os.makedirs(d, 0o700)
        yaml_path = h4.write_yaml(d)
        cfg = load_config(h4.write_config(d, h4.make_auto_config(d, 9090, yaml_path, mode="DRY_RUN")))
        snap = {"entry": cfg.allowlist[0], "health_state": "DEGRADED", "generation_uid": 1,
                "generation_known": True, "ambiguous": False}
        plan, records = _plan_for_failure(
            cfg, cfg.maintenance, cfg.maintenance.scout_executable, snap, {}, BASE,
            deadline=time.monotonic() - 1.0)
        self.assertEqual(plan["status"], "NO_SUITABLE_CANDIDATE")
        self.assertIn("CYCLE_TIME_BUDGET_EXHAUSTED", plan["reason_codes"])
        self.assertEqual(records, [])
        self.assertEqual(read_calls(d), [])
        self.assertIsNone(_bounded_timeout(120, time.monotonic() - 1.0))
        self.assertLessEqual(_bounded_timeout(120, time.monotonic() + 30.0, attempts=3), 10)
        self.assertEqual(_bounded_timeout(120, None), 120)

    def test_config_v4_example_and_validation(self):
        d = tempfile.mkdtemp(prefix="wem-m4-03-cfg-")
        try:
            wem_root = os.path.dirname(os.path.dirname(__file__))
            example = os.path.join(wem_root, "examples", "wem_config_v4_synthetic_dry_run.json")
            cfg = load_config(example)
            self.assertEqual(cfg.maintenance.mode, "DRY_RUN")
            self.assertFalse(cfg.maintenance.auto_maintenance_enabled)
            self.assertEqual(cfg.maintenance.cycle_time_budget_s, 450)
            self.assertEqual(cfg.transaction.broker_socket, "/run/wem/config-broker.sock")
            yaml_path = h4.write_yaml(d, name="mihomo-validation.yaml", text=h4.make_yaml_text())
            base = h4.make_auto_config(d, 9090, yaml_path, mode="AUTO_MAINTENANCE")
            validate_config_data(base)
            bad = json.loads(json.dumps(base))
            bad["transaction"]["broker_socket"] = "relative/socket.sock"
            with self.assertRaises(ConfigError) as ctx:
                validate_config_data(bad)
            self.assertEqual(ctx.exception.code, "CONFIG_VALUE")
            bad = json.loads(json.dumps(base))
            bad["maintenance"]["cycle_time_budget_s"] = 10
            with self.assertRaises(ConfigError) as ctx:
                validate_config_data(bad)
            self.assertEqual(ctx.exception.code, "CONFIG_VALUE")
            bad = json.loads(json.dumps(base))
            bad["maintenance"]["cycle_time_budget_s"] = "480"
            with self.assertRaises(ConfigError) as ctx:
                validate_config_data(bad)
            self.assertEqual(ctx.exception.code, "CONFIG_TYPE")
        finally:
            shutil.rmtree(d, ignore_errors=True)


class M403PackagingTests(unittest.TestCase):
    def test_systemd_units_and_broker_launcher(self):
        wem_root = os.path.dirname(os.path.dirname(__file__))
        with open(os.path.join(wem_root, "systemd", "wem-maintenance.service"), encoding="utf-8") as fh:
            maint = fh.read()
        for needle in (
            "Type=oneshot", "User=wem", "Group=wem", "WorkingDirectory=/opt/wem",
            "Environment=PYTHONPATH=/opt/wem",
            "ExecStart=/usr/bin/python3 -m wem maintenance run --config /etc/wem/wem.json --json",
            "SuccessExitStatus=0 3", "Restart=no", "NoNewPrivileges=true", "CapabilityBoundingSet=",
            "ProtectSystem=strict", "ProtectHome=true", "ReadWritePaths=/var/lib/wem",
            "ReadOnlyPaths=/etc/wem /opt/wem", "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
        ):
            self.assertIn(needle, maint, needle)
        self.assertNotIn("MemoryDenyWriteExecute=true", maint)
        self.assertIn("WARPScout", maint)
        with open(os.path.join(wem_root, "systemd", "wem-config-broker.service"), encoding="utf-8") as fh:
            broker = fh.read()
        for needle in (
            "Type=notify", "User=root", "Group=wem", "SupplementaryGroups=root",
            "ExecStart=/usr/bin/python3 -I /opt/wem/libexec/wem-config-broker.py --config /etc/wem/wem-broker.json",
            "Restart=on-failure", "RestartSec=2s", "RestartPreventExitStatus=2",
            "StartLimitIntervalSec=60", "StartLimitBurst=5", "TimeoutStartSec=15s",
            "NoNewPrivileges=true", "CapabilityBoundingSet=", "ProtectSystem=strict",
            "ProtectHome=true", "RestrictAddressFamilies=AF_UNIX", "MemoryDenyWriteExecute=true",
            "ReadWritePaths=/etc/mihomo /var/lib/wem-broker",
        ):
            self.assertIn(needle, broker, needle)
        broker_directives = "\n".join(
            line for line in broker.splitlines() if not line.lstrip().startswith("#"))
        self.assertNotIn("StateDirectory=", broker_directives)
        self.assertNotIn("StateDirectoryMode=", broker_directives)
        launcher = os.path.join(wem_root, "libexec", "wem-config-broker.py")
        self.assertTrue(os.path.isfile(launcher))
        with open(launcher, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("wem.config_broker", text)
        self.assertNotIn("http.client", text)


if __name__ == "__main__":
    unittest.main()
