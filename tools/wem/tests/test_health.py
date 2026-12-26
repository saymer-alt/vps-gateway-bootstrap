import copy
import dataclasses
import tempfile
import unittest
from datetime import datetime, timezone

import helpers
from wem.config import ScoutConfig, load_config
from wem.health import evaluate
from wem.mihomo_mock import MockMihomo
from wem.scout_adapter import parse_scout_inputs


class HealthAndMatrixTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wem-test-health-")

    def _run(self, cfg, fixture, scouts=None, streams=None, version="0.19.0", observed_at=None):
        cfg_path = helpers.write_json(self.tmp, "config.json", cfg)
        fix_path = helpers.write_json(self.tmp, "fixture.json", fixture)
        args = ["status", "--config", cfg_path, "--mihomo-fixture", fix_path, "--json"]
        if scouts is not None or streams is not None:
            args += ["--scout-version", version]
            if observed_at is not None:
                args += ["--scout-observed-at", observed_at]
            for i, res in enumerate(scouts or []):
                args += ["--scout-json", helpers.write_json(self.tmp, "scout%d.json" % i, res)]
            for i, text in enumerate(streams or []):
                args += ["--scout-stream-json", helpers.write_text(self.tmp, "stream%d.ndjson" % i, text)]
        code, out, err = helpers.run_cli(args)
        return code, (helpers.parse_json(out) if out.strip() else None), err

    def _per_proxy(self, report, name=helpers.WG1):
        for p in report["proxies"]:
            if p["name"] == name:
                return p
        self.fail("proxy %s not in report" % name)

    def _set_delay(self, fixture, names, status=None, responses=None, url=None):
        for name in names:
            urls = [url] if url else list(fixture["delay"][name].keys())
            for u in urls:
                if responses is not None:
                    fixture["delay"][name][u] = copy.deepcopy(responses)
                else:
                    fixture["delay"][name][u] = [{"status": status, "json": {"message": "probe error"}}] * 3

    def _unit_eval(self, cfg, fixture, scout_results=None, stream_texts=None, observed_at=None):
        cfg_path = helpers.write_json(self.tmp, "unit-config.json", cfg)
        loaded = load_config(cfg_path)
        fix = helpers.write_json(self.tmp, "unit-fixture.json", fixture)
        mock = MockMihomo(fix)
        now = datetime.now(timezone.utc)
        cfg_for_scout = ScoutConfig(1, "0.19.0", loaded.scout.tun_ping_count, loaded.health_policy.freshness_max_age_s)
        ctx = parse_scout_inputs([], [], "0.19.0", observed_at, cfg_for_scout, now)
        if scout_results or stream_texts:
            json_paths = [helpers.write_json(self.tmp, "u-scout%d.json" % i, r) for i, r in enumerate(scout_results or [])]
            stream_paths = [helpers.write_text(self.tmp, "u-stream%d.ndjson" % i, t) for i, t in enumerate(stream_texts or [])]
            ctx = parse_scout_inputs(json_paths, stream_paths, "0.19.0", observed_at, cfg_for_scout, now)
        return evaluate(loaded, mock, ctx, now), loaded

    def test_T01_healthy_endpoint(self):
        code, report, err = self._run(helpers.base_config(), helpers.healthy_fixture())
        self.assertEqual(code, 0, err)
        self.assertEqual(report["overall_state"], "HEALTHY")
        proxy = self._per_proxy(report)
        self.assertEqual(proxy["state"], "HEALTHY")
        self.assertIn("HEALTHY_CONFIRMED", proxy["reason_codes"])
        self.assertFalse(report["automatic_changes_allowed"])

    def test_T02_full_failure_single_proxy(self):
        fixture = helpers.healthy_fixture()
        self._set_delay(fixture, [helpers.WG1], status=503)
        code, report, err = self._run(helpers.base_config(), fixture)
        self.assertEqual(code, 4, err)
        self.assertEqual(report["overall_state"], "FAILED")
        proxy = self._per_proxy(report)
        self.assertEqual(proxy["state"], "FAILED")
        self.assertIn("ENDPOINT_FAILURE", proxy["reason_codes"])

    def test_T03_partial_degradation(self):
        fixture = helpers.healthy_fixture()
        fixture["delay"][helpers.WG1][helpers.TARGET2] = [
            {"status": 503, "json": {"message": "x"}},
            {"status": 503, "json": {"message": "x"}},
            {"status": 200, "json": {"delay": 50}},
        ]
        code, report, err = self._run(helpers.base_config(), fixture)
        self.assertEqual(code, 3, err)
        self.assertEqual(report["overall_state"], "DEGRADED")
        proxy = self._per_proxy(report)
        self.assertIn("PARTIAL_PROBE_FAILURE", proxy["reason_codes"])

    def test_T04_working_with_77pct_loss(self):
        res = helpers.scout_result(working=[helpers.scout_endpoint(loss_pct=77.0, tun_ping_ms=4202.0)])
        code, report, err = self._run(helpers.base_config(), helpers.healthy_fixture(), scouts=[res], observed_at=helpers.now_iso())
        self.assertEqual(code, 3, err)
        self.assertEqual(report["overall_state"], "DEGRADED")
        proxy = self._per_proxy(report)
        self.assertEqual(proxy["state"], "DEGRADED")
        self.assertIn("SCOUT_HIGH_LOSS", proxy["reason_codes"])

    def test_T05_trend_0_to_99(self):
        first = helpers.scout_result(working=[helpers.scout_endpoint(loss_pct=0.0, tun_ping_ms=6.0, ping_ms=6.0)])
        second = helpers.scout_result(working=[helpers.scout_endpoint(loss_pct=99.0, tun_ping_ms=4202.0, ping_ms=6.0)])
        code, report, err = self._run(
            helpers.base_config(), helpers.healthy_fixture(), scouts=[first, second], observed_at=helpers.now_iso()
        )
        self.assertEqual(code, 3, err)
        proxy = self._per_proxy(report)
        self.assertEqual(proxy["state"], "DEGRADED")
        self.assertIn("DEGRADATION_TREND", proxy["reason_codes"])
        self.assertIn("SCOUT_HIGH_LOSS", proxy["reason_codes"])
        self.assertNotEqual(report["overall_state"], "HEALTHY")

    def test_T06_external_icmp_healthy_tunnel_bad(self):
        res = helpers.scout_result(working=[helpers.scout_endpoint(loss_pct=99.0, tun_ping_ms=4202.0, ping_ms=6.0)])
        code, report, err = self._run(helpers.base_config(), helpers.healthy_fixture(), scouts=[res], observed_at=helpers.now_iso())
        self.assertEqual(code, 3, err)
        proxy = self._per_proxy(report)
        self.assertEqual(proxy["state"], "DEGRADED")
        self.assertIn("SCOUT_HIGH_LOSS", proxy["reason_codes"])
        self.assertEqual(proxy["observations"]["scout"]["loss_values"], [99.0])

    def test_T07_missing_endpoint(self):
        fixture = helpers.healthy_fixture()
        fixture["proxies"]["json"]["proxies"][helpers.WG1].pop("server")
        fixture["proxy"][helpers.WG1]["json"].pop("server")
        code, report, err = self._run(helpers.base_config(), fixture)
        self.assertEqual(code, 3, err)
        proxy = self._per_proxy(report)
        self.assertEqual(proxy["state"], "UNKNOWN")
        self.assertIn("ENDPOINT_MISSING", proxy["reason_codes"])
        self.assertNotEqual(proxy["state"], "FAILED")

    def test_T08_duplicate_reports_not_double_counted(self):
        res = helpers.scout_result(working=[helpers.scout_endpoint(loss_pct=0.0)])
        code, report, err = self._run(helpers.base_config(), helpers.healthy_fixture(), scouts=[res, res], observed_at=helpers.now_iso())
        self.assertEqual(code, 0, err)
        scout_in = report["inputs"]["scout"]
        self.assertEqual(scout_in["unique_reports"], 1)
        self.assertEqual(scout_in["duplicate_reports"], 1)
        self.assertIn("DUPLICATE_REPORT", [w["code"] for w in scout_in["warnings"]])
        self.assertEqual(scout_in["reports"][1]["status"], "DUPLICATE")

    def test_T09_stale_report_excluded(self):
        res = helpers.scout_result(working=[helpers.scout_endpoint(loss_pct=0.0)])
        code, report, err = self._run(
            helpers.base_config(), helpers.healthy_fixture(), scouts=[res], observed_at=helpers.old_iso(100000)
        )
        self.assertEqual(code, 0, err)  # active mock evidence still valid; stale Scout excluded
        self.assertEqual(report["inputs"]["scout"]["fresh_reports"], 0)
        self.assertIn("STALE_OBSERVATION", [w["code"] for w in report["warnings"]])
        base = load_config(helpers.write_json(self.tmp, "cfg-stale-unit.json", helpers.base_config()))
        cfg = dataclasses.replace(base, health_policy=dataclasses.replace(base.health_policy, targets=()))
        mock = MockMihomo(helpers.write_json(self.tmp, "fix-stale-unit.json", helpers.healthy_fixture()))
        now = datetime.now(timezone.utc)
        ctx = parse_scout_inputs([helpers.write_json(self.tmp, "scout-stale-unit.json", res)], [], "0.19.0",
                                 helpers.old_iso(100000), cfg.scout, now)
        rep = evaluate(cfg, mock, ctx, now)
        self.assertEqual(rep["overall_state"], "UNKNOWN")
        self.assertEqual(rep["proxies"][0]["state"], "UNKNOWN")
        self.assertIn("STALE_OBSERVATION", rep["proxies"][0]["reason_codes"])

    def test_T10_T11_T12_incomplete_malformed_incompatible_scout_unknown_without_active(self):
        cfg = helpers.base_config()
        loaded_cfg = helpers.base_config()
        # Unit-level no-active policy proves adapter errors leave UNKNOWN, never FAILED.
        base = load_config(helpers.write_json(self.tmp, "cfg-empty-targets.json", loaded_cfg))
        cfg_no_targets = dataclasses.replace(base, health_policy=dataclasses.replace(base.health_policy, targets=()))
        for text in ("{not-json", '{"version":1}'):
            bad_path = helpers.write_text(self.tmp, "bad-scout.json", text)
            mock = MockMihomo(helpers.write_json(self.tmp, "fix.json", helpers.healthy_fixture()))
            now = datetime.now(timezone.utc)
            ctx = parse_scout_inputs([bad_path], [], "0.19.0", helpers.now_iso(), cfg_no_targets.scout, now)
            rep = evaluate(cfg_no_targets, mock, ctx, now)
            self.assertEqual(rep["overall_state"], "UNKNOWN")
            self.assertEqual(rep["proxies"][0]["state"], "UNKNOWN")
            self.assertNotEqual(rep["proxies"][0]["state"], "FAILED")

    def test_T13_mass_degradation_guard(self):
        allow = [
            {"name": helpers.WG1, "transport": "wireguard", "path_kind": "direct"},
            {"name": helpers.WG2, "transport": "wireguard", "path_kind": "direct"},
        ]
        fixture = helpers.healthy_fixture(proxy_defs=[
            (helpers.WG1, helpers.WG1_SERVER, helpers.WG1_PORT, "WireGuard", ""),
            (helpers.WG2, helpers.WG2_SERVER, helpers.WG2_PORT, "WireGuard", ""),
        ])
        self._set_delay(fixture, [helpers.WG1, helpers.WG2], status=503)
        code, report, err = self._run(helpers.base_config(allowlist=allow), fixture)
        self.assertEqual(code, 3, err)
        self.assertEqual(report["overall_state"], "UNKNOWN")
        self.assertTrue(report["mass_guard"]["active"])
        self.assertIn("MULTIPLE_PROXIES_AFFECTED", report["mass_guard"]["reasons"])
        for name in (helpers.WG1, helpers.WG2):
            p = self._per_proxy(report, name)
            self.assertEqual(p["state"], "UNKNOWN")
            self.assertEqual(p["evidence_state"], "FAILED")
            self.assertIn("MASS_DEGRADATION_GUARD", p["reason_codes"])
        self.assertFalse(report["automatic_changes_allowed"])

    def test_T14_nested_transport_observation_only(self):
        cfg = helpers.base_config(allowlist=[{"name": helpers.NESTED, "transport": "wireguard", "path_kind": "nested"}])
        fixture = helpers.healthy_fixture(proxy_defs=[(helpers.NESTED, helpers.NESTED_SERVER, 2408, "WireGuard", "DIALER-SYNTH")])
        res = helpers.scout_result(working=[helpers.scout_endpoint(ip=helpers.NESTED_SERVER, port=2408)])
        code, report, err = self._run(cfg, fixture, scouts=[res], observed_at=helpers.now_iso())
        self.assertEqual(code, 3, err)
        proxy = self._per_proxy(report, helpers.NESTED)
        self.assertEqual(proxy["state"], "UNKNOWN")
        self.assertIn("NESTED_PATH_OBSERVATION_ONLY", proxy["reason_codes"])
        self.assertIn("SCOUT_PATH_NOT_APPLICABLE", proxy["reason_codes"])

    def test_T15_masque_observation_only(self):
        cfg = helpers.base_config(allowlist=[{"name": helpers.MASQUE, "transport": "masque", "path_kind": "masque"}])
        fixture = helpers.healthy_fixture(proxy_defs=[(helpers.MASQUE, helpers.MASQUE_SERVER, 443, "Masque", "")])
        res = helpers.scout_result(proto="masque-h2", working=[helpers.scout_endpoint(ip=helpers.MASQUE_SERVER, port=443)])
        code, report, err = self._run(cfg, fixture, scouts=[res], observed_at=helpers.now_iso())
        self.assertEqual(code, 3, err)
        proxy = self._per_proxy(report, helpers.MASQUE)
        self.assertEqual(proxy["state"], "UNKNOWN")
        self.assertIn("MASQUE_OBSERVATION_ONLY", proxy["reason_codes"])

    def test_T16_api_unavailable(self):
        fixture = helpers.healthy_fixture()
        fixture["proxies"] = {"status": 503, "json": {"proxies": {}}}
        code, report, err = self._run(helpers.base_config(), fixture)
        self.assertEqual(code, 3, err)
        self.assertEqual(report["overall_state"], "UNKNOWN")
        self.assertEqual(self._per_proxy(report)["state"], "UNKNOWN")
        self.assertIn("MIHOMO_API_ERROR", report["mass_guard"]["reasons"])

    def test_T18_scout_only_positive_is_suspect_not_healthy(self):
        base = load_config(helpers.write_json(self.tmp, "cfg-t18.json", helpers.base_config()))
        cfg = dataclasses.replace(base, health_policy=dataclasses.replace(base.health_policy, targets=()))
        mock = MockMihomo(helpers.write_json(self.tmp, "fix-t18.json", helpers.healthy_fixture()))
        res = helpers.scout_result(working=[helpers.scout_endpoint(loss_pct=0.0)])
        path = helpers.write_json(self.tmp, "scout-t18.json", res)
        now = datetime.now(timezone.utc)
        ctx = parse_scout_inputs([path], [], "0.19.0", helpers.now_iso(), cfg.scout, now)
        rep = evaluate(cfg, mock, ctx, now)
        proxy = rep["proxies"][0]
        self.assertEqual(proxy["state"], "SUSPECT")
        self.assertIn("SCOUT_ONLY_NOT_QUALIFIED", proxy["reason_codes"])
        self.assertNotEqual(rep["overall_state"], "HEALTHY")

    def test_T19_measured_false_is_unknown(self):
        base = load_config(helpers.write_json(self.tmp, "cfg-t19.json", helpers.base_config()))
        cfg = dataclasses.replace(base, health_policy=dataclasses.replace(base.health_policy, targets=()))
        mock = MockMihomo(helpers.write_json(self.tmp, "fix-t19.json", helpers.healthy_fixture()))
        res = helpers.scout_result(working=[helpers.scout_endpoint(measured=False)])
        path = helpers.write_json(self.tmp, "scout-t19.json", res)
        now = datetime.now(timezone.utc)
        ctx = parse_scout_inputs([path], [], "0.19.0", helpers.now_iso(), cfg.scout, now)
        rep = evaluate(cfg, mock, ctx, now)
        proxy = rep["proxies"][0]
        self.assertEqual(proxy["state"], "UNKNOWN")
        self.assertIn("LOSS_NOT_MEASURED", proxy["reason_codes"])

    def test_T20_threshold_statistically_unresolved(self):
        res = helpers.scout_result(working=[helpers.scout_endpoint(loss_pct=0.0)])
        code, report, err = self._run(helpers.base_config(tun_ping_count=10), helpers.healthy_fixture(), scouts=[res], observed_at=helpers.now_iso())
        self.assertEqual(code, 0, err)
        proxy = self._per_proxy(report)
        self.assertFalse(proxy["sample"]["threshold_statistically_resolved"])
        self.assertEqual(proxy["sample"]["loss_resolution_pct"], 10.0)
        self.assertIn("THRESHOLD_STATISTICALLY_UNRESOLVED", proxy["reason_codes"])
        self.assertIn("THRESHOLD_STATISTICALLY_UNRESOLVED", [w["code"] for w in report["warnings"]])

    def test_T21_scout_global_no_working_guard(self):
        res = helpers.scout_result(working=[], torn=[], total=1)
        code, report, err = self._run(helpers.base_config(), helpers.healthy_fixture(), scouts=[res], observed_at=helpers.now_iso())
        self.assertEqual(code, 3, err)
        self.assertEqual(report["overall_state"], "UNKNOWN")
        self.assertIn("SCOUT_NO_WORKING", report["mass_guard"]["reasons"])

    def test_T22_empty_scan_without_active_is_unknown(self):
        base = load_config(helpers.write_json(self.tmp, "cfg-t22.json", helpers.base_config()))
        cfg = dataclasses.replace(base, health_policy=dataclasses.replace(base.health_policy, targets=()))
        mock = MockMihomo(helpers.write_json(self.tmp, "fix-t22.json", helpers.healthy_fixture()))
        res = helpers.scout_result(working=[], torn=[], total=0)
        path = helpers.write_json(self.tmp, "scout-t22.json", res)
        now = datetime.now(timezone.utc)
        ctx = parse_scout_inputs([path], [], "0.19.0", helpers.now_iso(), cfg.scout, now)
        rep = evaluate(cfg, mock, ctx, now)
        self.assertEqual(rep["overall_state"], "UNKNOWN")
        self.assertEqual(rep["proxies"][0]["state"], "UNKNOWN")
        self.assertIn("SCOUT_EMPTY_SCAN", [w["code"] for w in rep["warnings"]])

    def test_T27_torn_down_is_degraded(self):
        other_working = helpers.scout_endpoint(ip="192.0.2.50", port=2408, loss_pct=0.0)
        res = helpers.scout_result(
            working=[other_working],
            torn=[helpers.scout_endpoint(loss_pct=20.0, torn=True)],
        )
        code, report, err = self._run(helpers.base_config(), helpers.healthy_fixture(), scouts=[res], observed_at=helpers.now_iso())
        self.assertEqual(code, 3, err)
        self.assertIn("SCOUT_TORN", self._per_proxy(report)["reason_codes"])
        self.assertEqual(self._per_proxy(report)["state"], "DEGRADED")

    def test_M02_version_mismatch_unknown(self):
        fixture = helpers.healthy_fixture()
        fixture["version"] = {"status": 200, "json": {"meta": True, "version": "v1.19.35"}}
        code, report, err = self._run(helpers.base_config(), fixture)
        self.assertEqual(code, 3, err)
        self.assertEqual(report["overall_state"], "UNKNOWN")
        self.assertIn("MIHOMO_API_ERROR", report["mass_guard"]["reasons"])
        self.assertEqual(self._per_proxy(report)["state"], "UNKNOWN")

    def test_M03_auth_error_unknown_no_failed(self):
        fixture = helpers.healthy_fixture()
        fixture["version"] = {"status": 401, "json": {"message": "unauthorized"}}
        code, report, err = self._run(helpers.base_config(), fixture)
        self.assertEqual(code, 3, err)
        self.assertEqual(report["overall_state"], "UNKNOWN")
        self.assertIn("API_AUTH_ERROR", [e["code"] for e in report["errors"]])
        self.assertNotEqual(self._per_proxy(report)["state"], "FAILED")

    def test_M04_forbidden_unknown_no_failed(self):
        fixture = helpers.healthy_fixture()
        fixture["version"] = {"status": 403, "json": {"message": "forbidden"}}
        code, report, err = self._run(helpers.base_config(), fixture)
        self.assertEqual(code, 3, err)
        self.assertEqual(report["overall_state"], "UNKNOWN")
        self.assertIn("API_FORBIDDEN", [e["code"] for e in report["errors"]])
        self.assertNotEqual(self._per_proxy(report)["state"], "FAILED")

    def test_M05_proxy_404_unknown(self):
        fixture = helpers.healthy_fixture()
        fixture["proxy"][helpers.WG1] = {"status": 404, "json": {"message": "not found"}}
        code, report, err = self._run(helpers.base_config(), fixture)
        self.assertEqual(code, 3, err)
        proxy = self._per_proxy(report)
        self.assertEqual(proxy["state"], "UNKNOWN")
        self.assertIn("PROXY_NOT_FOUND", proxy["reason_codes"])

    def test_M06_429_delay_unknown(self):
        fixture = helpers.healthy_fixture()
        self._set_delay(fixture, [helpers.WG1], status=429)
        code, report, err = self._run(helpers.base_config(), fixture)
        self.assertEqual(code, 3, err)
        self.assertIn("API_RATE_LIMITED", [e["code"] for e in report["errors"]])
        self.assertEqual(self._per_proxy(report)["state"], "UNKNOWN")

    def test_M07_500_inventory_unknown(self):
        fixture = helpers.healthy_fixture()
        fixture["proxies"] = {"status": 500, "json": {"proxies": {}}}
        code, report, err = self._run(helpers.base_config(), fixture)
        self.assertEqual(code, 3, err)
        self.assertIn("API_INTERNAL_ERROR", [e["code"] for e in report["errors"]])
        self.assertEqual(self._per_proxy(report)["state"], "UNKNOWN")

    def test_M10_504_delay_probe_timeout_failed(self):
        fixture = helpers.healthy_fixture()
        self._set_delay(fixture, [helpers.WG1], status=504)
        code, report, err = self._run(helpers.base_config(), fixture)
        self.assertEqual(code, 4, err)
        proxy = self._per_proxy(report)
        self.assertEqual(proxy["state"], "FAILED")
        self.assertIn("PROBE_TIMEOUT", proxy["reason_codes"])

    def test_M11_timeout_version_unknown(self):
        fixture = helpers.healthy_fixture()
        fixture["version"] = {"timeout": True}
        code, report, err = self._run(helpers.base_config(), fixture)
        self.assertEqual(code, 3, err)
        self.assertIn("API_TIMEOUT", [e["code"] for e in report["errors"]])
        self.assertEqual(self._per_proxy(report)["state"], "UNKNOWN")

    def test_M12_malformed_delay_unknown(self):
        fixture = helpers.healthy_fixture()
        for url in fixture["delay"][helpers.WG1]:
            fixture["delay"][helpers.WG1][url] = [{"status": 200, "json": {"delay": "bad"}}] * 3
        code, report, err = self._run(helpers.base_config(), fixture)
        self.assertEqual(code, 3, err)
        self.assertEqual(self._per_proxy(report)["state"], "UNKNOWN")
        self.assertIn("API_MALFORMED", [e["code"] for e in report["errors"]])

    def test_M13_delay_200_alive_false_is_unverified_suspect(self):
        fixture = helpers.healthy_fixture(alive=False)
        code, report, err = self._run(helpers.base_config(), fixture)
        self.assertEqual(code, 3, err)
        proxy = self._per_proxy(report)
        self.assertEqual(proxy["state"], "SUSPECT")
        self.assertIn("EXPECTED_STATUS_UNVERIFIED", proxy["reason_codes"])
        self.assertNotEqual(proxy["state"], "HEALTHY")

    def test_M15_global_network_error_guard(self):
        fixture = helpers.healthy_fixture()
        fixture["global"]["network_error"] = True
        code, report, err = self._run(helpers.base_config(), fixture)
        self.assertEqual(code, 3, err)
        self.assertEqual(report["overall_state"], "UNKNOWN")
        self.assertIn("GLOBAL_NETWORK_ERROR", report["mass_guard"]["reasons"])

    def test_M16_no_direct_proxy_guard(self):
        cfg = helpers.base_config(allowlist=[{"name": helpers.MASQUE, "transport": "masque", "path_kind": "masque"}])
        fixture = helpers.healthy_fixture(proxy_defs=[(helpers.MASQUE, helpers.MASQUE_SERVER, 443, "Masque", "")])
        code, report, err = self._run(cfg, fixture)
        self.assertEqual(code, 3, err)
        self.assertEqual(report["overall_state"], "UNKNOWN")
        self.assertIn("UNCERTAIN_GLOBAL_STATE", report["mass_guard"]["reasons"])

    def test_T26_scout_no_match_not_failure(self):
        base = load_config(helpers.write_json(self.tmp, "cfg-t26.json", helpers.base_config()))
        cfg = dataclasses.replace(base, health_policy=dataclasses.replace(base.health_policy, targets=()))
        mock = MockMihomo(helpers.write_json(self.tmp, "fix-t26.json", helpers.healthy_fixture()))
        res = helpers.scout_result(working=[helpers.scout_endpoint(ip="192.0.2.99", port=2408)])
        path = helpers.write_json(self.tmp, "scout-t26.json", res)
        now = datetime.now(timezone.utc)
        ctx = parse_scout_inputs([path], [], "0.19.0", helpers.now_iso(), cfg.scout, now)
        rep = evaluate(cfg, mock, ctx, now)
        self.assertEqual(rep["proxies"][0]["state"], "UNKNOWN")
        self.assertIn("SCOUT_NO_MATCH", rep["proxies"][0]["reason_codes"])


if __name__ == "__main__":
    unittest.main()
