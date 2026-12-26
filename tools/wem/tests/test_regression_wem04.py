"""WEM-04A extended regressions and negative tests (synthetic-only, MVP-1 core)."""
import copy
import dataclasses
import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

import helpers
from wem.config import ConfigError, ScoutConfig, load_config, validate_config_data
from wem.health import evaluate
from wem.mihomo_mock import MockMihomo
from wem.models import ScoutError
from wem.scout_adapter import parse_scout_inputs, validate_scout_result


class RegressionWem04Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wem-test-wem04-")

    def _write(self, name, data):
        return helpers.write_json(self.tmp, name, data)

    def _run(self, cfg, fixture, scouts=None, streams=None, version="0.19.0", observed_at=None, prefix="r"):
        cfg_path = self._write(prefix + "-config.json", cfg)
        fix_path = self._write(prefix + "-fixture.json", fixture)
        args = ["status", "--config", cfg_path, "--mihomo-fixture", fix_path, "--json"]
        if scouts is not None or streams is not None:
            args += ["--scout-version", version]
            if observed_at is not None:
                args += ["--scout-observed-at", observed_at]
            for i, res in enumerate(scouts or []):
                args += ["--scout-json", self._write("%s-scout%d.json" % (prefix, i), res)]
            for i, text in enumerate(streams or []):
                args += ["--scout-stream-json", helpers.write_text(self.tmp, "%s-stream%d.ndjson" % (prefix, i), text)]
        code, out, err = helpers.run_cli(args)
        return code, (helpers.parse_json(out) if out.strip() else None), err

    def _unit_eval(self, cfg_dict, fixture, scouts=None, observed_at=None, paths=None, tun_ping_count=10):
        cfg_path = self._write("unit-config.json", cfg_dict)
        base = load_config(cfg_path)
        cfg = dataclasses.replace(
            base,
            health_policy=dataclasses.replace(base.health_policy, targets=()),
            scout=dataclasses.replace(base.scout, tun_ping_count=tun_ping_count),
        )
        mock = MockMihomo(self._write("unit-fixture.json", fixture))
        now = datetime.now(timezone.utc)
        json_paths = list(paths or [])
        if scouts:
            json_paths.extend(self._write("unit-scout%d.json" % i, r) for i, r in enumerate(scouts))
        ctx = parse_scout_inputs(json_paths, [], "0.19.0", observed_at, cfg.scout, now)
        return evaluate(cfg, mock, ctx, now), ctx

    @staticmethod
    def _proxy(report, name=helpers.WG1):
        for item in report["proxies"]:
            if item["name"] == name:
                return item
        raise AssertionError("proxy %s not found" % name)

    def _set_delay(self, fixture, names, status):
        for name in names:
            for url in fixture["delay"][name]:
                fixture["delay"][name][url] = [{"status": status, "json": {"message": "probe error"}}] * 3

    # --- Regression matrix (applicable MVP-1 diagnostic core) ---

    def test_R01_scout_pass_mihomo_fail_is_failed(self):
        fixture = helpers.healthy_fixture()
        self._set_delay(fixture, [helpers.WG1], 503)
        scout = helpers.scout_result(working=[helpers.scout_endpoint(loss_pct=0.0)])
        code, report, err = self._run(helpers.base_config(), fixture, scouts=[scout], observed_at=helpers.now_iso())
        self.assertEqual(code, 4, err)
        proxy = self._proxy(report)
        self.assertEqual(proxy["state"], "FAILED")
        self.assertEqual(proxy["evidence_state"], "FAILED")
        self.assertIn("ENDPOINT_FAILURE", proxy["reason_codes"])
        self.assertNotEqual(proxy["state"], "HEALTHY")

    def test_R02_scout_pass_then_scout_fail_is_degraded_trend(self):
        first = helpers.scout_result(working=[helpers.scout_endpoint(loss_pct=0.0)])
        second = helpers.scout_result(working=[helpers.scout_endpoint(loss_pct=99.0)])
        report, _ctx = self._unit_eval(
            helpers.base_config(), helpers.healthy_fixture(), scouts=[first, second], observed_at=helpers.now_iso()
        )
        proxy = self._proxy(report)
        self.assertEqual(proxy["state"], "DEGRADED")
        self.assertIn("SCOUT_HIGH_LOSS", proxy["reason_codes"])
        self.assertIn("DEGRADATION_TREND", proxy["reason_codes"])
        self.assertNotIn("HEALTHY", proxy["state"])

    def test_R04_alive_false_after_successful_history_is_unverified(self):
        fixture = helpers.healthy_fixture(alive=False)
        fixture["proxy"][helpers.WG1]["json"]["history"] = [
            {"delay": 21}, {"delay": 22}, {"delay": 21}, {"delay": 16},
        ]
        code, report, err = self._run(helpers.base_config(), fixture)
        self.assertEqual(code, 3, err)
        proxy = self._proxy(report)
        self.assertEqual(proxy["state"], "SUSPECT")
        self.assertEqual(proxy["evidence_state"], "SUSPECT")
        self.assertIn("EXPECTED_STATUS_UNVERIFIED", proxy["reason_codes"])
        self.assertNotIn(proxy["state"], ("HEALTHY", "FAILED"))

    def test_R05_three_wg_simultaneous_instability_guard(self):
        names = (helpers.WG1, helpers.WG2, "WARP-WG-SYNTH-3")
        allow = [{"name": n, "transport": "wireguard", "path_kind": "direct"} for n in names]
        fixture = helpers.healthy_fixture(proxy_defs=[
            (helpers.WG1, helpers.WG1_SERVER, helpers.WG1_PORT, "WireGuard", ""),
            (helpers.WG2, helpers.WG2_SERVER, helpers.WG2_PORT, "WireGuard", ""),
            ("WARP-WG-SYNTH-3", "192.0.2.30", 2408, "WireGuard", ""),
        ])
        self._set_delay(fixture, names, 503)
        code, report, err = self._run(helpers.base_config(allowlist=allow), fixture)
        self.assertEqual(code, 3, err)
        self.assertEqual(report["overall_state"], "UNKNOWN")
        self.assertTrue(report["mass_guard"]["active"])
        self.assertIn("MULTIPLE_PROXIES_AFFECTED", report["mass_guard"]["reasons"])
        for name in names:
            proxy = self._proxy(report, name)
            self.assertEqual(proxy["state"], "UNKNOWN")
            self.assertEqual(proxy["evidence_state"], "FAILED")
            self.assertIn("MASS_DEGRADATION_GUARD", proxy["reason_codes"])
        self.assertFalse(report["automatic_changes_allowed"])

    def test_R08_delay_404_is_per_proxy_unknown_not_global_guard(self):
        allow = [
            {"name": helpers.WG1, "transport": "wireguard", "path_kind": "direct"},
            {"name": helpers.WG2, "transport": "wireguard", "path_kind": "direct"},
        ]
        fixture = helpers.healthy_fixture(proxy_defs=[
            (helpers.WG1, helpers.WG1_SERVER, helpers.WG1_PORT, "WireGuard", ""),
            (helpers.WG2, helpers.WG2_SERVER, helpers.WG2_PORT, "WireGuard", ""),
        ])
        for url in fixture["delay"][helpers.WG1]:
            fixture["delay"][helpers.WG1][url] = [{"status": 404, "json": {"message": "not found"}}] * 3
        code, report, err = self._run(helpers.base_config(allowlist=allow), fixture)
        self.assertEqual(code, 3, err)
        self.assertEqual(report["overall_state"], "UNKNOWN")
        self.assertEqual(self._proxy(report, helpers.WG1)["state"], "UNKNOWN")
        self.assertIn("PROXY_NOT_FOUND", self._proxy(report, helpers.WG1)["reason_codes"])
        self.assertEqual(self._proxy(report, helpers.WG2)["state"], "HEALTHY")
        self.assertNotIn("MIHOMO_API_ERROR", report["mass_guard"]["reasons"])
        self.assertFalse(report["mass_guard"]["active"])
        self.assertIn("PROXY_NOT_FOUND", [e["code"] for e in report["errors"]])

    def test_R09_fresh_evidence_priority_over_stale(self):
        old_negative = self._write("old-negative.json", helpers.scout_result(
            torn=[helpers.scout_endpoint(loss_pct=99.0, torn=True)]
        ))
        now = datetime.now(timezone.utc)
        old_ts = (now - timedelta(seconds=100000)).timestamp()
        os.utime(old_negative, (old_ts, old_ts))
        fresh_positive = self._write("fresh-positive.json", helpers.scout_result(
            working=[helpers.scout_endpoint(loss_pct=0.0)]
        ))
        report, ctx = self._unit_eval(
            helpers.base_config(), helpers.healthy_fixture(), paths=[old_negative, fresh_positive]
        )
        self.assertEqual(ctx["fresh_count"], 1)
        proxy = self._proxy(report)
        self.assertEqual(proxy["state"], "SUSPECT")
        self.assertIn("SCOUT_ONLY_NOT_QUALIFIED", proxy["reason_codes"])
        self.assertNotIn("SCOUT_TORN", proxy["reason_codes"])
        self.assertTrue(proxy["freshness"]["scout_stale_matches"])

    def test_R10_insufficient_sample_unknown_size_note(self):
        scout = helpers.scout_result(working=[helpers.scout_endpoint(loss_pct=10.0)])
        report, _ctx = self._unit_eval(
            helpers.base_config(tun_ping_count=None),
            helpers.healthy_fixture(),
            scouts=[scout],
            observed_at=helpers.now_iso(),
            tun_ping_count=None,
        )
        proxy = self._proxy(report)
        self.assertEqual(proxy["state"], "DEGRADED")
        self.assertFalse(proxy["sample"]["sample_size_known"])
        self.assertIsNone(proxy["sample"]["loss_resolution_pct"])
        self.assertFalse(proxy["sample"]["threshold_statistically_resolved"])
        self.assertIn("SAMPLE_SIZE_UNKNOWN", proxy["notes"])
        self.assertIn("THRESHOLD_STATISTICALLY_UNRESOLVED", proxy["reason_codes"])

    def test_R11_endpoint_change_same_proxy_name_ignores_old_endpoint(self):
        fixture = helpers.healthy_fixture(proxy_defs=[
            (helpers.WG1, helpers.WG2_SERVER, helpers.WG1_PORT, "WireGuard", ""),
        ])
        old_scout = helpers.scout_result(working=[helpers.scout_endpoint()])
        report, _ctx = self._unit_eval(
            helpers.base_config(), fixture, scouts=[old_scout], observed_at=helpers.now_iso()
        )
        proxy = self._proxy(report)
        self.assertEqual(proxy["endpoint"]["server"], helpers.WG2_SERVER)
        self.assertEqual(proxy["observations"]["scout"]["matched_reports"], 0)
        self.assertEqual(proxy["state"], "UNKNOWN")
        self.assertIn("SCOUT_NO_MATCH", proxy["reason_codes"])

    def test_R18_nested_unknown_does_not_override_healthy_direct(self):
        allow = [
            {"name": helpers.WG1, "transport": "wireguard", "path_kind": "direct"},
            {"name": helpers.NESTED, "transport": "wireguard", "path_kind": "nested"},
        ]
        fixture = helpers.healthy_fixture(proxy_defs=[
            (helpers.WG1, helpers.WG1_SERVER, helpers.WG1_PORT, "WireGuard", ""),
            (helpers.NESTED, helpers.NESTED_SERVER, 2408, "WireGuard", "DIALER-SYNTH"),
        ])
        code, report, err = self._run(helpers.base_config(allowlist=allow), fixture, prefix="r18")
        self.assertEqual(code, 3, err)
        self.assertEqual(self._proxy(report, helpers.WG1)["state"], "HEALTHY")
        self.assertEqual(self._proxy(report, helpers.NESTED)["state"], "UNKNOWN")
        self.assertIn("NESTED_PATH_OBSERVATION_ONLY", self._proxy(report, helpers.NESTED)["reason_codes"])
        self.assertFalse(report["mass_guard"]["active"])
        self.assertEqual(report["overall_state"], "UNKNOWN")

    def test_R19_direct_awg_requires_qualification_and_options_untouched(self):
        fixture = helpers.healthy_fixture()
        for section in ("proxies",):
            snapshot = fixture[section]["json"]["proxies"][helpers.WG1]
            snapshot["amnezia-wg-option"] = {"Jc": 4, "Jmin": 40, "Jmax": 70}
            snapshot["persistent-keepalive"] = 25
            snapshot["remote-dns-resolve"] = True
        snapshot2 = fixture["proxy"][helpers.WG1]["json"]
        snapshot2["amnezia-wg-option"] = {"Jc": 4, "Jmin": 40, "Jmax": 70}
        snapshot2["persistent-keepalive"] = 25
        snapshot2["remote-dns-resolve"] = True
        fix_path = self._write("awg-fixture.json", fixture)
        with open(fix_path, "rb") as fh:
            before = fh.read()
        code, report, err = self._run(helpers.base_config(), fixture, prefix="r19")
        self.assertEqual(code, 3, err)
        proxy = self._proxy(report)
        self.assertEqual(proxy["state"], "UNKNOWN")
        self.assertIn("DIRECT_AWG_REQUIRES_QUALIFICATION", proxy["reason_codes"])
        self.assertNotEqual(proxy["state"], "HEALTHY")
        self.assertFalse(report["automatic_changes_allowed"])
        with open(fix_path, "rb") as fh:
            self.assertEqual(before, fh.read())

    def test_R20_R21_dialer_wg_observation_only_and_direct_scout_not_applicable(self):
        cfg = helpers.base_config(allowlist=[{"name": helpers.NESTED, "transport": "wireguard", "path_kind": "nested"}])
        fixture = helpers.healthy_fixture(proxy_defs=[
            (helpers.NESTED, helpers.NESTED_SERVER, 2408, "WireGuard", "SYNTH-UPSTREAM"),
        ])
        scout = helpers.scout_result(working=[helpers.scout_endpoint(ip=helpers.NESTED_SERVER, port=2408, loss_pct=0.0)])
        code, report, err = self._run(cfg, fixture, scouts=[scout], observed_at=helpers.now_iso(), prefix="r20")
        self.assertEqual(code, 3, err)
        proxy = self._proxy(report, helpers.NESTED)
        self.assertEqual(proxy["state"], "UNKNOWN")
        self.assertIn("NESTED_PATH_OBSERVATION_ONLY", proxy["reason_codes"])
        self.assertIn("SCOUT_PATH_NOT_APPLICABLE", proxy["reason_codes"])
        self.assertNotEqual(proxy["state"], "HEALTHY")

    def test_R22_fail_closed_and_no_automatic_changes(self):
        bad = helpers.write_text(self.tmp, "bad-fixture.json", "{not json")
        cfg = self._write("r22-config.json", helpers.base_config())
        code, out, err = helpers.run_cli(["status", "--config", cfg, "--mihomo-fixture", bad])
        self.assertEqual(code, 2)
        self.assertNotIn("Traceback", err)
        fixture = helpers.healthy_fixture()
        fixture["global"]["network_error"] = True
        code, report, err = self._run(helpers.base_config(), fixture, prefix="r22b")
        self.assertEqual(code, 3, err)
        self.assertFalse(report["automatic_changes_allowed"])
        self.assertTrue(report["mass_guard"]["active"])
        self.assertEqual(report["overall_state"], "UNKNOWN")
        # G2 guard blocks overall verdict; a HEALTHY direct proxy keeps its
        # preliminary state per HEALTH-CONTRACT §5 (only negative states are downgraded).
        self.assertEqual(self._proxy(report)["state"], "HEALTHY")

    def test_R23_two_independent_instances_different_configs(self):
        dir_a = os.path.join(self.tmp, "instance-a")
        dir_b = os.path.join(self.tmp, "instance-b")
        os.makedirs(dir_a)
        os.makedirs(dir_b)
        cfg_a = helpers.write_json(dir_a, "config.json", helpers.base_config())
        fix_a = helpers.write_json(dir_a, "fixture.json", helpers.healthy_fixture())
        allow_b = [{"name": helpers.WG2, "transport": "wireguard", "path_kind": "direct"}]
        cfg_b = helpers.write_json(dir_b, "config.json", helpers.base_config(allowlist=allow_b))
        fixture_b = helpers.healthy_fixture(proxy_defs=[
            (helpers.WG2, helpers.WG2_SERVER, helpers.WG2_PORT, "WireGuard", ""),
        ])
        self._set_delay(fixture_b, [helpers.WG2], 503)
        fix_b = helpers.write_json(dir_b, "fixture.json", fixture_b)
        files_a_before = set(os.listdir(dir_a))
        files_b_before = set(os.listdir(dir_b))
        code_a, out_a, err_a = helpers.run_cli(["status", "--config", cfg_a, "--mihomo-fixture", fix_a, "--json"])
        code_b, out_b, err_b = helpers.run_cli(["status", "--config", cfg_b, "--mihomo-fixture", fix_b, "--json"])
        self.assertEqual(code_a, 0, err_a)
        self.assertEqual(code_b, 4, err_b)
        rep_a = helpers.parse_json(out_a)
        rep_b = helpers.parse_json(out_b)
        self.assertEqual(rep_a["overall_state"], "HEALTHY")
        self.assertEqual(rep_b["overall_state"], "FAILED")
        self.assertEqual([p["name"] for p in rep_a["proxies"]], [helpers.WG1])
        self.assertEqual([p["name"] for p in rep_b["proxies"]], [helpers.WG2])
        self.assertTrue(rep_a["automatic_changes_allowed"] is False)
        self.assertTrue(rep_b["automatic_changes_allowed"] is False)
        self.assertEqual(set(os.listdir(dir_a)), files_a_before)
        self.assertEqual(set(os.listdir(dir_b)), files_b_before)

    # --- Additional negative validation tests ---

    def test_negative_timestamps_timezone_future_nanoseconds(self):
        res = helpers.scout_result(working=[helpers.scout_endpoint()])
        path = self._write("ts.json", res)
        cfg = ScoutConfig(1, "0.19.0", 10, 21600)
        now = datetime.now(timezone.utc)
        ctx = parse_scout_inputs([path], [], "0.19.0", "2026-12-26T12:00:00", cfg, now)
        self.assertEqual(ctx["fresh_count"], 0)
        self.assertEqual(ctx["reports"][0]["freshness"], "FRESHNESS_UNKNOWN")
        self.assertIn("FRESHNESS_UNKNOWN", [w["code"] for w in ctx["warnings"]])
        future = (now + timedelta(seconds=3600)).replace(microsecond=0).isoformat()
        ctx2 = parse_scout_inputs([path], [], "0.19.0", future, cfg, now)
        self.assertEqual(ctx2["fresh_count"], 0)
        self.assertEqual(ctx2["reports"][0]["freshness"], "FRESHNESS_INVALID")
        nano = now.replace(microsecond=123456).isoformat().replace("+00:00", "123789+00:00")
        ctx3 = parse_scout_inputs([path], [], "0.19.0", nano, cfg, now)
        self.assertEqual(ctx3["fresh_count"], 1)
        self.assertEqual(ctx3["reports"][0]["observed_at"], now.replace(microsecond=123456).isoformat())
        self.assertIn("MTIME_FALLBACK_USED", [w["code"] for w in parse_scout_inputs(
            [path], [], "0.19.0", None, cfg, now)["warnings"]])
        self.assertIn("STALE_OBSERVATION", [w["code"] for w in parse_scout_inputs(
            [path], [], "0.19.0", helpers.old_iso(100000), cfg, now)["warnings"]])

    def test_negative_same_timestamp_contradiction_and_unordered_history(self):
        first = helpers.scout_result(working=[helpers.scout_endpoint(loss_pct=0.0)])
        second = helpers.scout_result(working=[helpers.scout_endpoint(loss_pct=99.0)])
        fixture = helpers.healthy_fixture()
        fixture["proxies"]["json"]["proxies"][helpers.WG1]["history"] = [
            {"delay": 0}, {"delay": 21}, {"delay": "bad"}, {"delay": 0},
        ]
        fixture["proxy"][helpers.WG1]["json"]["history"] = [
            {"delay": 0}, {"delay": 21}, {"delay": "bad"}, {"delay": 0},
        ]
        report, _ctx = self._unit_eval(
            helpers.base_config(), fixture, scouts=[first, second], observed_at=helpers.now_iso()
        )
        proxy = self._proxy(report)
        self.assertEqual(proxy["state"], "DEGRADED")
        self.assertNotEqual(proxy["state"], "HEALTHY")

    def test_negative_numeric_edge_cases_no_crash(self):
        cfg = helpers.base_config()
        cfg["health_policy"]["degraded_loss_pct"] = 10 ** 400
        with self.assertRaises(ConfigError) as ctx:
            validate_config_data(cfg)
        self.assertEqual(ctx.exception.code, "CONFIG_VALUE")
        cfg2 = helpers.base_config()
        cfg2["scout"]["expected_version"] = "garbage"
        with self.assertRaises(ConfigError) as ctx2:
            validate_config_data(cfg2)
        self.assertEqual(ctx2.exception.code, "CONFIG_VALUE")
        ep = helpers.scout_endpoint(ping_ms=10 ** 400)
        with self.assertRaises(ScoutError) as ctx3:
            validate_scout_result(helpers.scout_result(working=[ep]))
        self.assertEqual(ctx3.exception.code, "SCOUT_SCHEMA_INVALID")
        for bad in (101.0, -1.0, True):
            ep2 = helpers.scout_endpoint(loss_pct=bad)
            with self.assertRaises(ScoutError) as ctx4:
                validate_scout_result(helpers.scout_result(working=[ep2]))
            self.assertEqual(ctx4.exception.code, "SCOUT_SCHEMA_INVALID")
        ep3 = helpers.scout_endpoint(measured=True, loss_pct=None)
        with self.assertRaises(ScoutError) as ctx5:
            validate_scout_result(helpers.scout_result(working=[ep3]))
        self.assertEqual(ctx5.exception.code, "SCOUT_INCONSISTENT")
        ep4 = helpers.scout_endpoint(port=True)
        with self.assertRaises(ScoutError):
            validate_scout_result(helpers.scout_result(working=[ep4]))

    def test_negative_fixture_delay_range_and_body_strict_parsing(self):
        fixture = helpers.healthy_fixture()
        for url in fixture["delay"][helpers.WG1]:
            fixture["delay"][helpers.WG1][url] = [{"status": 200, "json": {"delay": -1}}] * 3
        code, report, err = self._run(helpers.base_config(), fixture, prefix="neg-delay-neg")
        self.assertEqual(code, 3, err)
        self.assertEqual(self._proxy(report)["state"], "UNKNOWN")
        self.assertIn("API_MALFORMED", [e["code"] for e in report["errors"]])
        big = helpers.healthy_fixture()
        for url in big["delay"][helpers.WG1]:
            big["delay"][helpers.WG1][url] = [{"status": 200, "json": {"delay": 10 ** 400}}] * 3
        code, report, err = self._run(helpers.base_config(), big, prefix="neg-delay-big")
        self.assertEqual(code, 3, err)
        self.assertIn("API_MALFORMED", [e["code"] for e in report["errors"]])
        body_fix = helpers.healthy_fixture()
        body_fix["version"] = {"status": 200, "body": '{"meta": true, "meta": true, "version": "v1.19.36"}'}
        code, report, err = self._run(helpers.base_config(), body_fix, prefix="neg-body-dup")
        self.assertEqual(code, 3, err)
        self.assertEqual(report["overall_state"], "UNKNOWN")
        self.assertIn("API_MALFORMED", [e["code"] for e in report["errors"]])

    def test_negative_proxy_shape_and_type_matching(self):
        fixture = helpers.healthy_fixture()
        fixture["proxy"][helpers.WG1]["json"]["name"] = "OTHER-PROXY"
        fixture["proxies"]["json"]["proxies"][helpers.WG1]["name"] = "OTHER-PROXY"
        code, report, err = self._run(helpers.base_config(), fixture, prefix="neg-name")
        self.assertEqual(code, 3, err)
        proxy = self._proxy(report)
        self.assertEqual(proxy["state"], "UNKNOWN")
        self.assertIn("API_MALFORMED", proxy["reason_codes"])
        fixture2 = helpers.healthy_fixture(proxy_defs=[
            (helpers.WG1, helpers.WG1_SERVER, helpers.WG1_PORT, "StrangeWireGuardThing", ""),
        ])
        code2, report2, err2 = self._run(helpers.base_config(), fixture2, prefix="neg-type")
        self.assertEqual(code2, 3, err2)
        proxy2 = self._proxy(report2)
        self.assertEqual(proxy2["state"], "UNKNOWN")
        self.assertIn("PATH_KIND_MISMATCH", proxy2["reason_codes"])
        cfg_other = helpers.base_config(allowlist=[
            {"name": helpers.WG1, "transport": "other", "path_kind": "direct"},
        ])
        fixture3 = helpers.healthy_fixture(proxy_defs=[
            (helpers.WG1, helpers.WG1_SERVER, helpers.WG1_PORT, "Other", ""),
        ])
        code3, report3, err3 = self._run(cfg_other, fixture3, prefix="neg-other")
        self.assertEqual(code3, 3, err3)
        self.assertEqual(self._proxy(report3)["state"], "UNKNOWN")
        self.assertIn("TRANSPORT_UNSUPPORTED", self._proxy(report3)["reason_codes"])

    def test_negative_secret_plaintext_never_echoed(self):
        sentinel = "SENTINEL_SECRET_WEM04"
        cfg = helpers.base_config()
        cfg["mihomo"]["secret_ref"]["value"] = sentinel
        path = self._write("secret-config.json", cfg)
        code, out, err = helpers.run_cli(["config", "validate", "--config", path, "--json"])
        self.assertEqual(code, 2)
        self.assertNotIn(sentinel, out + err)
        self.assertIn("CONFIG_UNKNOWN_FIELD", out + err)
        cfg2 = helpers.base_config()
        cfg2["mihomo"]["api_base"] = "http://user:" + sentinel + "@127.0.0.1:9090"
        with self.assertRaises(ConfigError) as ctx:
            validate_config_data(cfg2)
        self.assertEqual(ctx.exception.code, "CONFIG_URL_CREDENTIALS")
        self.assertNotIn(sentinel, ctx.exception.message)


if __name__ == "__main__":
    unittest.main()
