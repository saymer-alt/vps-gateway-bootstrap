"""WARPScout v0.19.0 CLI compatibility tests (synthetic fixtures; no external scans)."""
import json
import os
import tempfile
import unittest

import helpers as base_helpers
from wem.scout_runner import build_scan_args, run_scout_discover, split_target


class WarpScoutCLICompatibilityTests(unittest.TestCase):
    def test_build_scan_args_match_official_v019_flags(self):
        discovery = build_scan_args(request_timeout_s=3, account_file="/tmp/synthetic-account.json", stream_json=False)
        self.assertEqual(discovery[:6], ["scan", "-p", "wg", "-P", "-no-report", "-t"])
        self.assertIn("-json", discovery)
        self.assertNotIn("-stream-json", discovery)
        self.assertEqual(discovery[discovery.index("-a") + 1], "/tmp/synthetic-account.json")
        self.assertNotIn("-target", discovery)
        verify = build_scan_args(request_timeout_s=2, account_file="/tmp/synthetic-account.json", stream_json=True,
                                 target_ip="198.51.100.10", target_port=2408)
        self.assertIn("-stream-json", verify)
        self.assertEqual(verify[verify.index("-target") + 1], "198.51.100.10")
        self.assertEqual(verify[verify.index("-port") + 1], "2408")
        ip, port, canonical = split_target("198.51.100.10:2408")
        self.assertEqual((ip, port, canonical), ("198.51.100.10", 2408, "198.51.100.10:2408"))

    def test_stream_json_and_account_file_handling(self):
        tmp = tempfile.mkdtemp(prefix="wem-wc-stream-")
        script = os.path.join(tmp, "wc.py")
        result = base_helpers.scout_result(working=[base_helpers.scout_endpoint()])
        code = """#!/usr/bin/env python3
import json, sys
R = json.loads(%r)
if "-stream-json" in sys.argv:
    print(json.dumps({"event":"progress","phase":"tunnels","done":0,"total":R["total"]}))
    print(json.dumps({"event":"endpoint","endpoint":R["working"][0]}))
    print(json.dumps({"event":"done","result":R}))
else:
    print(json.dumps(R))
""" % json.dumps(result)
        with open(script, "w", encoding="utf-8") as fh:
            fh.write(code)
        os.chmod(script, 0o700)
        account = os.path.join(tmp, "synthetic-account.json")
        with open(account, "w", encoding="utf-8") as fh:
            fh.write("SYNTH-ACCOUNT-SENTINEL-NOT-READ")
        out = run_scout_discover(script, 2, 100000, 10000, 20, retries=0, request_timeout_s=2,
                                 account_file=account, stream_json=True)
        self.assertEqual(out["working"][0]["canonical_endpoint"], "198.51.100.10:2408")
        self.assertNotIn("SYNTH-ACCOUNT-SENTINEL", json.dumps(out))

    def test_official_schema_shape_accepted(self):
        result = base_helpers.scout_result(working=[base_helpers.scout_endpoint()])
        # field set matches official v1 schema (all endpoint fields present, no extras)
        self.assertEqual(set(result.keys()), {"$schema", "version", "proto", "total", "working_count", "best", "picks", "working", "torn"})
        self.assertEqual(result["version"], 1)

    def test_active_endpoint_required_for_current_verification_fail_closed(self):
        from wem.config import load_config
        from wem.maintenance import run_maintenance_dry_run
        from wem import storage
        import helpers_m2 as h2
        tmp = tempfile.mkdtemp(prefix="wem-wc-target-")
        exe = os.path.join(tmp, "wc.py")
        with open(exe, "w", encoding="utf-8") as fh:
            fh.write("#!/usr/bin/env python3\nimport sys\nsys.exit(2)\n")
        os.chmod(exe, 0o700)
        cfg = h2.make_config(tmp, mode="mock", monitor={"min_samples": 2})
        # allowlist without active_endpoint => current confirmation cannot run
        cfg["allowlist"] = [{"name": h2.WG_A, "transport": "wireguard", "path_kind": "direct", "profile": "DIRECT-WG", "generation": "g1"}]
        cfg["maintenance"] = {"enabled": True, "mode": "DRY_RUN", "active_checks_enabled": True, "scout_executable": exe,
                               "scout_account_file": os.path.join(tmp, "account.json"),
                               "sustained_failure_min_duration_s": 1, "sustained_failure_min_windows": 1,
                               "active_failure_repeats": 1}
        path = h2.write_json(tmp, "cfg.json", cfg)
        conf = load_config(path)
        now = 2000000000000000000
        conn = storage.open_db(conf.storage.db_path, readonly=False, create_parent=True)
        try:
            with storage.write_transaction(conn):
                conn.execute("INSERT INTO proxy_generations (instance_id, proxy_name, generation_id, generation_source, profile, transport, path_kind, started_at_ns, active) VALUES (?,?,?,?,?,?,?,?,1)",
                             (conf.instance_id, h2.WG_A, "g1", "operator_config", "DIRECT-WG", "wireguard", "direct", now))
                gen = conn.execute("SELECT generation_uid FROM proxy_generations WHERE active=1").fetchone()[0]
                run_id = storage.insert_monitor_run(conn, now, now, "OK", "AVAILABLE", "v1.19.36", None, None, 5, 5, "fp")
                for i in range(5):
                    delay = 0
                    storage.insert_observation(conn, "k%d" % i, run_id, gen, conf.instance_id, h2.WG_A,
                                               now - (4 - i) * 10 * 1000000000, delay, 0, "main", None)
        finally:
            storage.close_db(conn)
        run_maintenance_dry_run(conf, now_ns=now - 1000000000)
        r = run_maintenance_dry_run(conf, now_ns=now)
        p = r["proxies"][0]
        self.assertEqual(p["maintenance_state"], "UNKNOWN")
        self.assertIsNone(p["plan"])


if __name__ == "__main__":
    unittest.main()
