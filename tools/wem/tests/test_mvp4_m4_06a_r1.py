"""WEM-M4-06A-R1 tests: cold-boot broker dependency and structured diagnostics."""
import hashlib
import json
import os
import shutil
import socket
import tempfile
import threading
import time
import unittest
from unittest import mock

import helpers as h
import helpers_m4 as h4
from wem import apply_adapter as aa
from wem import config_broker as cb
from wem import monitor as mon
from wem.apply_adapter import BrokerConfigAdapter
from wem.config import load_config
from wem.config_broker import ConfigBrokerClient, ConfigBrokerServer
from wem.models import TransactionError
from wem.transaction import run_maintenance_transaction

WEM_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class _Broker:
    def __init__(self, cfg):
        self.cfg = cfg
        self.server = ConfigBrokerServer(cfg)
        self.server.bind()
        self.thread = threading.Thread(target=self.server.serve_forever)
        self.thread.daemon = True
        self.thread.start()

    def close(self):
        self.server.stop()
        try:
            self.server.close()
        except Exception:
            pass
        self.thread.join(timeout=3)
        try:
            os.unlink(self.cfg["socket_path"])
        except OSError:
            pass


class ColdBootBrokerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wem-r1-")
        self.servers = []

    def tearDown(self):
        for s in self.servers:
            try:
                s.close()
            except Exception:
                pass
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _config(self, name="cfg", broker=True, socket_override=None, mode="DRY_RUN"):
        d = os.path.join(self.tmp, name)
        os.makedirs(d, 0o700)
        yaml_path = h4.write_yaml(d, mode=0o600)
        cfg_dict = h4.make_auto_config(
            d, 9, yaml_path, mode=mode,
            maintenance={"active_failure_repeats": 1,
                         "sustained_failure_min_duration_s": 1,
                         "sustained_failure_min_windows": 1,
                         "cycle_time_budget_s": 60})
        sock = os.path.join(d, "broker.sock") if socket_override is None else socket_override
        if broker:
            cfg_dict["transaction"]["broker_socket"] = sock
            cfg_dict["transaction"]["backup_dir"] = os.path.join(d, "broker-backups")
        cfg_path = h4.write_config(d, cfg_dict)
        return load_config(cfg_path), cfg_path, yaml_path, sock, d

    def _broker_cfg(self, yaml_path, sock, backup_dir=None):
        return {
            "schema_version": 1, "socket_path": sock, "socket_mode": 0o660,
            "socket_group": None, "allowed_uid": os.getuid(), "config_path": yaml_path,
            "proxy_name": "WG-A", "backup_dir": backup_dir or os.path.join(os.path.dirname(yaml_path), "broker-backups"),
            "owner_uid": os.geteuid(), "owner_gid": os.getegid(), "max_config_bytes": 4194304,
        }

    def _start_broker(self, yaml_path, sock):
        b = _Broker(self._broker_cfg(yaml_path, sock))
        self.servers.append(b)
        return b

    def test_R01_cold_boot_dependency_dropin_contract(self):
        with open(os.path.join(WEM_ROOT, "systemd", "wem-maintenance.service"), encoding="utf-8") as fh:
            base = fh.read()
        self.assertNotIn("Requires=wem-config-broker.service", base)
        self.assertNotIn("After=wem-config-broker.service", base)
        with open(os.path.join(WEM_ROOT, "systemd", "wem-maintenance-broker.conf"), encoding="utf-8") as fh:
            dropin = fh.read()
        self.assertIn("[Unit]", dropin)
        self.assertIn("Requires=wem-config-broker.service", dropin)
        self.assertIn("After=wem-config-broker.service", dropin)
        cfg, _cfg_path, yaml_path, sock, _d = self._config("r01")
        self._start_broker(yaml_path, sock)
        report = run_maintenance_transaction(cfg, now_ns=2000000000000000000)
        self.assertIn(report["outcome"], ("NO_ACTION", "BLOCKED", "DRY_RUN_VALIDATED"))
        self.assertNotIn("BROKER_UNAVAILABLE", report.get("transaction", {}).get("reason_codes", []))

    def test_R02_missing_socket_blocks_with_broker_unavailable(self):
        cfg, _cfg_path, yaml_path, sock, d = self._config("r02")
        before = h4.read_bytes(yaml_path)
        report = run_maintenance_transaction(cfg, now_ns=2000000000000000000)
        self.assertEqual(report["outcome"], "BLOCKED")
        self.assertEqual(report["exit_code"], 3)
        self.assertEqual(report["transaction"]["reason_codes"], ["BROKER_UNAVAILABLE"])
        self.assertEqual(report["errors"][0]["code"], "BROKER_UNAVAILABLE")
        self.assertFalse(os.path.exists(sock))
        self.assertEqual(h4.read_bytes(yaml_path), before)
        self.assertFalse(os.path.exists(os.path.join(d, "broker-backups")))

    def test_R03_startup_failure_regular_file_is_fail_closed(self):
        d = os.path.join(self.tmp, "r03")
        os.makedirs(d, 0o700)
        sock = os.path.join(d, "broken.sock")
        with open(sock, "w", encoding="utf-8") as fh:
            fh.write("not a socket")
        cfg, _cfg_path, yaml_path, _sock, _d = self._config("r03cfg", socket_override=sock)
        before = h4.read_bytes(yaml_path)
        report = run_maintenance_transaction(cfg, now_ns=2000000000000000000)
        self.assertEqual(report["outcome"], "BLOCKED")
        self.assertEqual(report["transaction"]["reason_codes"], ["BROKER_UNAVAILABLE"])
        self.assertEqual(h4.read_bytes(yaml_path), before)

    def test_R04_readiness_delay_times_out_fail_closed(self):
        d = os.path.join(self.tmp, "r04")
        os.makedirs(d, 0o700)
        path = os.path.join(d, "slow.sock")
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(path)
        listener.listen(1)
        stop = threading.Event()

        def slow_accept():
            listener.settimeout(0.2)
            while not stop.is_set():
                try:
                    conn, _ = listener.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                stop.wait(2.0)
                try:
                    conn.close()
                except OSError:
                    pass
        th = threading.Thread(target=slow_accept)
        th.daemon = True
        th.start()
        cfg, _cfg_path, yaml_path, _sock, _d = self._config("r04cfg", socket_override=path)
        before = h4.read_bytes(yaml_path)
        orig_init = cb.ConfigBrokerClient.__init__

        def fast_init(self, socket_path, timeout_s=0.15, max_response_bytes=cb.MAX_RESPONSE_BYTES):
            orig_init(self, socket_path, timeout_s=timeout_s, max_response_bytes=max_response_bytes)

        try:
            with mock.patch.object(cb.ConfigBrokerClient, "__init__", fast_init):
                report = run_maintenance_transaction(cfg, now_ns=2000000000000000000)
        finally:
            stop.set()
            listener.close()
            th.join(timeout=1)
        self.assertEqual(report["outcome"], "BLOCKED")
        self.assertEqual(report["transaction"]["reason_codes"], ["BROKER_TIMEOUT"])
        self.assertEqual(h4.read_bytes(yaml_path), before)

    def test_R05_broker_restart_allows_next_maintenance(self):
        cfg, _cfg_path, yaml_path, sock, _d = self._config("r05")
        b = self._start_broker(yaml_path, sock)
        r1 = run_maintenance_transaction(cfg, now_ns=2000000000000000000)
        self.assertNotEqual(r1["transaction"]["reason_codes"], ["BROKER_UNAVAILABLE"])
        b.close()
        self.servers.remove(b)
        self.assertFalse(os.path.exists(sock))
        b2 = self._start_broker(yaml_path, sock)
        r2 = run_maintenance_transaction(cfg, now_ns=2000000000000000000)
        self.assertNotEqual(r2["transaction"]["reason_codes"], ["BROKER_UNAVAILABLE"])
        self.assertIn(r2["outcome"], ("NO_ACTION", "BLOCKED", "DRY_RUN_VALIDATED"))
        self.assertIsNotNone(b2)

    def test_R06_monitor_works_without_broker(self):
        cfg, cfg_path, _yaml_path, sock, d = self._config("r06")
        self.assertFalse(os.path.exists(sock))
        fixture = os.path.join(d, "fixture.json")
        with open(fixture, "w", encoding="utf-8") as fh:
            json.dump(h.healthy_fixture(), fh)
        # Monitor uses the passive/mock transport and never constructs the transaction adapter.
        report = mon.run_monitor_once(cfg, live=False, mock_fixture=fixture)
        self.assertNotIn("BROKER_UNAVAILABLE", json.dumps(report))
        self.assertIsInstance(report.get("outcome"), str)
        self.assertEqual(report.get("mode"), "MONITOR_ONLY")

    def test_R07_maintenance_without_configured_broker_still_runs(self):
        cfg, _cfg_path, yaml_path, _sock, d = self._config("r07", broker=False)
        before = h4.read_bytes(yaml_path)
        report = run_maintenance_transaction(cfg, now_ns=2000000000000000000)
        self.assertNotEqual(report.get("transaction", {}).get("reason_codes"), ["BROKER_UNAVAILABLE"])
        self.assertIn(report["outcome"], ("NO_ACTION", "BLOCKED", "DRY_RUN_VALIDATED"))
        self.assertEqual(h4.read_bytes(yaml_path), before)

    def test_R08_yaml_unchanged_when_broker_unavailable(self):
        cfg, _cfg_path, yaml_path, _sock, d = self._config("r08")
        before_sha = h4.file_sha(yaml_path)
        before_files = sorted(os.listdir(d))
        report = run_maintenance_transaction(cfg, now_ns=2000000000000000000)
        self.assertEqual(report["outcome"], "BLOCKED")
        self.assertEqual(h4.file_sha(yaml_path), before_sha)
        self.assertEqual(sorted(os.listdir(d)), before_files)
        self.assertFalse(os.path.exists(os.path.join(d, "broker-backups")))

    def test_R09_cli_json_diagnostics_not_internal_error(self):
        import subprocess
        import sys
        cfg, cfg_path, _yaml_path, _sock, _d = self._config("r09")
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        p = subprocess.run([sys.executable, "-m", "wem", "maintenance", "run", "--config", cfg_path, "--json"],
                           cwd=WEM_ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=30)
        self.assertEqual(p.returncode, 3, p.stderr)
        self.assertNotIn("INTERNAL_ERROR", p.stderr)
        data = json.loads(p.stdout)
        self.assertEqual(data["outcome"], "BLOCKED")
        self.assertIn("BROKER_UNAVAILABLE", data["transaction"]["reason_codes"])
        self.assertEqual(data["errors"][0]["code"], "BROKER_UNAVAILABLE")

    def test_R10_m4_05_statedirectory_fix_remains_intact(self):
        with open(os.path.join(WEM_ROOT, "systemd", "wem-config-broker.service"), encoding="utf-8") as fh:
            broker = fh.read()
        directives = "\n".join(l for l in broker.splitlines() if not l.lstrip().startswith("#"))
        self.assertNotIn("StateDirectory=", directives)
        self.assertIn("ReadWritePaths=/etc/mihomo /var/lib/wem-broker", directives)
        with open(os.path.join(WEM_ROOT, "systemd", "wem-maintenance-broker.conf"), encoding="utf-8") as fh:
            dropin = fh.read()
        self.assertNotIn("StateDirectory=", dropin)
        self.assertIn("Type=notify", broker)
        self.assertIn("Requires=wem-config-broker.service", dropin)


if __name__ == "__main__":
    unittest.main()
