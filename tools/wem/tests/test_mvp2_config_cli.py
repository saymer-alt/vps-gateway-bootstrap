"""MVP-2 config schema v2, CLI contract and report tests (T30, T31, T34, C05, CLI exit codes)."""
import json
import os
import shutil
import tempfile
import time
import unittest
from unittest import mock

import helpers as base_helpers
import helpers_m2 as h2
from wem.config import ConfigError, load_config, validate_config_data
from wem.monitor import run_monitor_once
from wem import storage

SEC = 1000000000


class ConfigCliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wem-m2-cig-")
        self.base = time.time_ns() - 60 * SEC
        self.server = None

    def tearDown(self):
        if self.server is not None:
            self.server.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _entries(self, base=None, count=5, delay=20):
        base = base or self.base
        return [h2.history_entry(delay, base - (50 - i * 8) * SEC) for i in range(count)]

    def _live_cfg(self, port, **kwargs):
        cfg = h2.make_config(self.tmp, mode="passive", api_base="http://127.0.0.1:%d" % port,
                             monitor={"min_samples": 2}, **kwargs)
        return cfg

    def _write_cfg(self, name, cfg):
        return h2.write_json(self.tmp, name, cfg)

    # Schema v2 validation and C05 portability/configurability
    def test_config_v2_validation_and_portability(self):
        cfg = h2.make_config(self.tmp)
        loaded = validate_config_data(cfg)
        self.assertEqual(loaded.schema_version, 2)
        self.assertEqual(loaded.instance_id, "synthetic-instance")
        self.assertEqual(loaded.monitor.interval_seconds, 30)
        self.assertEqual(loaded.monitor.retention_days, 30)
        self.assertEqual(loaded.allowlist[0].profile, "DIRECT-WG")
        self.assertEqual(loaded.allowlist[0].generation, "g1")
        self.assertEqual(loaded.storage.db_path, cfg["storage"]["db_path"])
        # configurable interval/retention and arbitrary absolute paths (no hardcoded VPS paths)
        custom = h2.make_config(self.tmp, instance_id="custom-inst-2", monitor={"interval_seconds": 60, "retention_days": 7},
                                db_name="custom/data.db", lock_name="custom/run.lock")
        loaded2 = validate_config_data(custom)
        self.assertEqual(loaded2.monitor.interval_seconds, 60)
        self.assertEqual(loaded2.monitor.retention_days, 7)
        self.assertTrue(loaded2.storage.db_path.endswith("custom/data.db"))
        # profiles validation
        for profile, transport, path_kind in (("DIRECT-AWG", "wireguard", "direct"), ("DIALER-WG", "wireguard", "nested")):
            c = h2.make_config(self.tmp, allowlist=[{"name": h2.WG_A, "transport": transport, "path_kind": path_kind, "profile": profile, "generation": "g1"}])
            self.assertEqual(validate_config_data(c).allowlist[0].profile, profile)
        bad = h2.make_config(self.tmp, allowlist=[{"name": h2.WG_A, "transport": "wireguard", "path_kind": "direct", "profile": "DIALER-WG"}])
        with self.assertRaises(ConfigError):
            validate_config_data(bad)
        bad = h2.make_config(self.tmp, allowlist=[{"name": h2.WG_A, "transport": "wireguard", "path_kind": "direct", "profile": "BOGUS"}])
        with self.assertRaises(ConfigError):
            validate_config_data(bad)
        bad = h2.make_config(self.tmp, allowlist=[{"name": h2.WG_A, "transport": "wireguard", "path_kind": "direct", "profile": "DIRECT-WG", "generation": "bad token!"}])
        with self.assertRaises(ConfigError):
            validate_config_data(bad)
        # schema v1 base config with version 2 still rejected with schema code (MVP-1 compatibility)
        v1 = base_helpers.base_config()
        v1["schema_version"] = 2
        with self.assertRaises(ConfigError) as ctx:
            validate_config_data(v1)
        self.assertEqual(ctx.exception.code, "CONFIG_SCHEMA_VERSION")
        # monitor ranges
        for bad_monitor in ({"interval_seconds": 5}, {"retention_days": 0}, {"default_window": "2h"},
                            {"min_samples": 0}, {"suspect_success_pct": 60, "degraded_success_pct": 70},
                            {"exit_group": "   "}):
            c = h2.make_config(self.tmp, monitor=bad_monitor)
            with self.assertRaises(ConfigError):
                validate_config_data(c)
        # storage paths required/absolute
        c = h2.make_config(self.tmp)
        c["storage"]["db_path"] = "relative/file.db"
        with self.assertRaises(ConfigError):
            validate_config_data(c)
        # secret ref none valid, file requires absolute, unknown field rejected
        c = h2.make_config(self.tmp, secret_ref={"type": "none"})
        self.assertEqual(validate_config_data(c).mihomo.secret_ref_type, "none")
        c = h2.make_config(self.tmp, secret_ref={"type": "file", "path": "/etc/wem/mihomo.secret"})
        self.assertEqual(validate_config_data(c).mihomo.secret_ref_type, "file")
        c = h2.make_config(self.tmp, secret_ref={"type": "file", "path": "/etc/wem/mihomo.secret", "value": "plain"})
        with self.assertRaises(ConfigError) as ctx:
            validate_config_data(c)
        self.assertIn(ctx.exception.code, ("CONFIG_UNKNOWN_FIELD", "CONFIG_SECRET_REF_INVALID"))

    # CLI version/config validate/modes
    def test_cli_version_config_validate_and_modes(self):
        code, out, err = base_helpers.run_cli(["version"])
        self.assertEqual(code, 0)
        self.assertIn("0.4.0-mvp4", out)
        code, out, err = base_helpers.run_cli(["--version"])
        self.assertEqual(code, 0)
        self.assertIn("0.4.0-mvp4", out)
        cfg_path = self._write_cfg("config-v2.json", h2.make_config(self.tmp))
        code, out, err = base_helpers.run_cli(["config", "validate", "--config", cfg_path, "--json"])
        self.assertEqual(code, 0, err)
        parsed = json.loads(out)
        self.assertTrue(parsed["valid"])
        self.assertEqual(parsed["schema_version"], 2)
        # mock/live separation
        cfg_mock = self._write_cfg("config-mock.json", h2.make_config(self.tmp, mode="mock"))
        code, out, err = base_helpers.run_cli(["monitor", "once", "--config", cfg_mock])
        self.assertEqual(code, 2)
        code, out, err = base_helpers.run_cli(["monitor", "once", "--config", cfg_mock, "--live"])
        self.assertEqual(code, 2)
        code, out, err = base_helpers.run_cli(["history", "--config", cfg_mock])
        self.assertEqual(code, 2)
        code, out, err = base_helpers.run_cli(["status", "--config", cfg_mock, "--live"])
        self.assertEqual(code, 2)
        # config validate must not read secret contents
        sentinel_path = h2.write_secret(self.tmp, "CONFIG-VALIDATE-SENTINEL", name="secret-sentinel")
        c = h2.make_config(self.tmp, secret_ref={"type": "file", "path": sentinel_path})
        cfg_secret = self._write_cfg("config-secret.json", c)
        opened = []
        real_open = open
        def tracked_open(file, *args, **kwargs):
            opened.append(str(file))
            return real_open(file, *args, **kwargs)
        with mock.patch("builtins.open", side_effect=tracked_open):
            code, out, err = base_helpers.run_cli(["config", "validate", "--config", cfg_secret, "--json"])
        self.assertEqual(code, 0)
        self.assertNotIn(sentinel_path, opened)
        self.assertNotIn("CONFIG-VALIDATE-SENTINEL", out + err)

    # T34 report contract via live server + CLI monitor/status/history
    def test_T34_report_contract_monitor_status_history(self):
        proxies = {
            h2.WG_A: h2.make_proxy(name=h2.WG_A, history=self._entries()),
            h2.WG_B: h2.make_proxy(name=h2.WG_B, history=self._entries(), extra={
                h2.SYNTH_TARGET: {"alive": True, "history": [h2.history_entry(25, self.base - 10 * SEC)]}
            }),
            "SYNTH-EXIT": h2.make_group(members=[h2.WG_A, h2.WG_B], now=h2.WG_A, test_url=h2.SYNTH_TARGET),
        }
        self.server = h2.SyntheticMihomoServer(proxies=proxies)
        cfg = self._live_cfg(self.server.port)
        cfg_path = self._write_cfg("config-live.json", cfg)
        code, out, err = base_helpers.run_cli(["monitor", "once", "--config", cfg_path, "--live", "--json"])
        self.assertEqual(code, 0, err)
        monitor_json = json.loads(out)
        self.assertEqual(monitor_json["schema_version"], 2)
        self.assertEqual(monitor_json["mode"], "MONITOR_ONLY")
        self.assertFalse(monitor_json["automatic_changes_allowed"])
        self.assertEqual(monitor_json["api"]["status"], "AVAILABLE")
        self.assertIn("metrics_by_series", monitor_json["proxies"][0])
        self.assertIn("main", monitor_json["proxies"][0]["metrics_by_series"])
        requests_before = len(self.server.requests)
        # status/history are DB-only: no additional network requests
        code, out, err = base_helpers.run_cli(["status", "--config", cfg_path, "--live", "--json"])
        self.assertEqual(code, 0, err)
        status_json = json.loads(out)
        self.assertEqual(status_json["overall_state"], "HEALTHY")
        self.assertFalse(status_json["automatic_changes_allowed"])
        code, out, err = base_helpers.run_cli(["history", "--config", cfg_path, "--live", "--json"])
        self.assertEqual(code, 0, err)
        history_json = json.loads(out)
        self.assertEqual(history_json["exit_code"], 0)
        self.assertIn("observations", history_json)
        self.assertEqual(len(self.server.requests), requests_before)
        # human report contract
        code, out, err = base_helpers.run_cli(["status", "--config", cfg_path, "--live"])
        self.assertEqual(code, 0, err)
        for needle in ("WEM Monitor 0.4.0-mvp4", "Mode: MONITOR_ONLY", "NOT PRODUCTION QUALIFIED",
                       "Generated:", "API: AVAILABLE", "History windows:", "WG-A", "DIRECT-WG",
                       "mihomo_history.main", "Selected exit:", "Reserve:", "Overall: HEALTHY",
                       "Automatic changes: DISABLED"):
            self.assertIn(needle, out)
        # monitor human
        code, out, err = base_helpers.run_cli(["monitor", "once", "--config", cfg_path, "--live"])
        self.assertEqual(code, 0, err)
        self.assertIn("Automatic changes: DISABLED", out)
        self.assertIn("NOT PRODUCTION QUALIFIED", out)
        # history human
        code, out, err = base_helpers.run_cli(["history", "--config", cfg_path, "--live"])
        self.assertEqual(code, 0, err)
        self.assertIn("WEM History 0.4.0-mvp4", out)
        self.assertIn("source=mihomo_history", out)

    def test_cli_mock_monitor_and_exit_codes(self):
        base = self.base
        proxies = {
            h2.WG_A: h2.make_proxy(name=h2.WG_A, history=self._entries(base)),
            "SYNTH-EXIT": h2.make_group(members=[h2.WG_A], now=h2.WG_A),
        }
        fixture_path = h2.write_json(self.tmp, "fixture.json", h2.make_fixture(proxies))
        cfg = h2.make_config(self.tmp, mode="mock", monitor={"min_samples": 2})
        cfg_path = self._write_cfg("config-mockrun.json", cfg)
        code, out, err = base_helpers.run_cli(["monitor", "once", "--config", cfg_path, "--mock-fixture", fixture_path, "--json"])
        self.assertEqual(code, 0, err)
        parsed = json.loads(out)
        self.assertEqual(parsed["observations_new"], 5)
        self.assertEqual(parsed["api"]["status"], "AVAILABLE")
        # degraded proxy is exit 3, not monitor failure
        bad = [h2.history_entry(0 if i < 8 else 20, base - (50 - i * 5) * SEC) for i in range(10)]
        fixture_bad = h2.write_json(self.tmp, "fixture-bad.json", h2.make_fixture({
            h2.WG_A: h2.make_proxy(name=h2.WG_A, history=bad),
            "SYNTH-EXIT": h2.make_group(members=[h2.WG_A], now=h2.WG_A),
        }))
        cfg_bad = h2.make_config(self.tmp, mode="mock", monitor={"min_samples": 2}, db_name="state/bad.sqlite3", lock_name="state/bad.lock")
        cfg_bad_path = self._write_cfg("config-bad.json", cfg_bad)
        code, out, err = base_helpers.run_cli(["monitor", "once", "--config", cfg_bad_path, "--mock-fixture", fixture_bad, "--json"])
        self.assertEqual(code, 3, err)
        self.assertEqual(json.loads(out)["overall_state"], "DEGRADED")
        # API failure in mock fixture (503 version) => exit 4
        fixture_err = h2.make_fixture({})
        fixture_err["version"] = {"status": 503, "json": {"message": "unavailable"}}
        fixture_err_path = h2.write_json(self.tmp, "fixture-err.json", fixture_err)
        cfg_err = h2.make_config(self.tmp, mode="mock", monitor={"min_samples": 2}, db_name="state/err.sqlite3", lock_name="state/err.lock")
        cfg_err_path = self._write_cfg("config-err.json", cfg_err)
        code, out, err = base_helpers.run_cli(["monitor", "once", "--config", cfg_err_path, "--mock-fixture", fixture_err_path, "--json"])
        self.assertEqual(code, 4, err)
        self.assertEqual(json.loads(out)["api"]["error_code"], "API_UNAVAILABLE")
        # storage failure => exit 5
        cfg_stor = h2.make_config(self.tmp, mode="mock", monitor={"min_samples": 2})
        cfg_stor["storage"]["db_path"] = self.tmp  # directory path is not a valid DB file
        cfg_stor["storage"]["lock_path"] = os.path.join(self.tmp, "lock")
        cfg_stor_path = self._write_cfg("config-stor.json", cfg_stor)
        code, out, err = base_helpers.run_cli(["monitor", "once", "--config", cfg_stor_path, "--mock-fixture", fixture_path, "--json"])
        self.assertEqual(code, 5, err)
        self.assertNotIn("Traceback", err)

    def test_status_live_unknown_generation_and_gaps_in_report(self):
        # unknown generation config with fixture
        entries = self._entries()
        proxies = {h2.WG_A: h2.make_proxy(name=h2.WG_A, history=entries), "SYNTH-EXIT": h2.make_group(members=[h2.WG_A])}
        fixture_path = h2.write_json(self.tmp, "fixture.json", h2.make_fixture(proxies))
        cfg = h2.make_config(self.tmp, mode="mock", allowlist=[{"name": h2.WG_A, "transport": "wireguard", "path_kind": "direct", "profile": "DIRECT-WG"}], monitor={"min_samples": 2})
        cfg_path = self._write_cfg("config.json", cfg)
        code, out, err = base_helpers.run_cli(["monitor", "once", "--config", cfg_path, "--mock-fixture", fixture_path, "--json"])
        self.assertEqual(code, 3, err)
        parsed = json.loads(out)
        self.assertEqual(parsed["proxies"][0]["generation_state"], "GENERATION_UNKNOWN")
        self.assertIn("GENERATION_UNKNOWN", parsed["proxies"][0]["reason_codes"])
        human_code, human_out, human_err = base_helpers.run_cli(["monitor", "once", "--config", cfg_path, "--mock-fixture", fixture_path])
        self.assertEqual(human_code, 3)
        self.assertIn("GENERATION_UNKNOWN", human_out)
        # status live requires passive config; make passive copy sharing DB
        passive_cfg = json.loads(json.dumps(cfg))
        passive_cfg["mihomo"]["mode"] = "passive"
        passive_path = self._write_cfg("config-passive.json", passive_cfg)
        code, out, err = base_helpers.run_cli(["status", "--config", passive_path, "--live", "--json"])
        self.assertEqual(code, 3, err)
        report = json.loads(out)
        self.assertEqual(report["proxies"][0]["state"], "UNKNOWN")
        self.assertIn("GENERATION_UNKNOWN", report["proxies"][0]["reason_codes"])


if __name__ == "__main__":
    unittest.main()
