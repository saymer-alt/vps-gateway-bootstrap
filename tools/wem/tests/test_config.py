import copy
import json
import os
import tempfile
import unittest

import helpers
from wem.config import ConfigError, load_config, validate_config_data


class ConfigTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wem-test-config-")

    def _write(self, cfg):
        return helpers.write_json(self.tmp, "config.json", cfg)

    def _write_raw(self, text):
        return helpers.write_text(self.tmp, "config_raw.json", text)

    def test_C01_valid_fixture_config(self):
        path = os.path.join(os.path.dirname(__file__), "fixtures", "healthy_config.json")
        cfg = load_config(path)
        self.assertEqual(cfg.schema_version, 1)
        self.assertEqual(cfg.mihomo.mode, "mock")
        self.assertEqual(cfg.allowlist[0].name, helpers.WG1)
        self.assertEqual(cfg.scout.expected_version, "0.19.0")
        self.assertEqual(cfg.health_policy.freshness_max_age_s, 21600)
        self.assertFalse(cfg.mihomo.secret_ref_path == "")

    def test_C02_unknown_field_and_bad_types(self):
        cfg = helpers.base_config()
        cfg["unexpected"] = True
        with self.assertRaises(ConfigError) as ctx:
            validate_config_data(cfg)
        self.assertEqual(ctx.exception.code, "CONFIG_UNKNOWN_FIELD")
        cfg = helpers.base_config()
        cfg["health_policy"]["repeats"] = True
        with self.assertRaises(ConfigError) as ctx:
            validate_config_data(cfg)
        self.assertEqual(ctx.exception.code, "CONFIG_TYPE")
        cfg = helpers.base_config()
        cfg["schema_version"] = 2
        with self.assertRaises(ConfigError) as ctx:
            validate_config_data(cfg)
        self.assertEqual(ctx.exception.code, "CONFIG_SCHEMA_VERSION")

    def test_C03_http_mode_rejected(self):
        cfg = helpers.base_config(mode="http")
        with self.assertRaises(ConfigError) as ctx:
            validate_config_data(cfg)
        self.assertEqual(ctx.exception.code, "CONFIG_UNSUPPORTED_MODE")

    def test_C04_secret_ref_and_no_secret_read(self):
        cfg = helpers.base_config()
        cfg["mihomo"]["secret_ref"] = {"type": "env", "path": "/tmp/x"}
        with self.assertRaises(ConfigError) as ctx:
            validate_config_data(cfg)
        self.assertEqual(ctx.exception.code, "CONFIG_SECRET_REF_INVALID")
        cfg = helpers.base_config()
        cfg["mihomo"]["secret_ref"] = {"type": "file", "path": "relative/path"}
        with self.assertRaises(ConfigError) as ctx:
            validate_config_data(cfg)
        self.assertEqual(ctx.exception.code, "CONFIG_SECRET_REF_INVALID")
        cfg = helpers.base_config()
        cfg["mihomo"]["secret_ref"] = {"type": "file", "path": "/nonexistent/wem/secret-sentinel"}
        loaded = load_config(self._write(cfg))
        self.assertEqual(loaded.mihomo.secret_ref_path, "/nonexistent/wem/secret-sentinel")

    def test_C05_allowlist_targets_mass_guard(self):
        bad_cases = []
        cfg = helpers.base_config(allowlist=[])
        bad_cases.append(cfg)
        cfg = helpers.base_config(allowlist=[
            {"name": helpers.WG1, "transport": "wireguard", "path_kind": "direct"},
            {"name": helpers.WG1, "transport": "wireguard", "path_kind": "direct"},
        ])
        bad_cases.append(cfg)
        cfg = helpers.base_config(allowlist=[{"name": helpers.WG1, "transport": "masque", "path_kind": "direct"}])
        bad_cases.append(cfg)
        cfg = helpers.base_config(targets=[])
        bad_cases.append(cfg)
        cfg = helpers.base_config(targets=[{"url": helpers.TARGET1, "expected_status": [99]}])
        bad_cases.append(cfg)
        cfg = helpers.base_config(repeats=0)
        bad_cases.append(cfg)
        cfg = helpers.base_config(repeats=2, failed_confirmations=10)
        bad_cases.append(cfg)
        cfg = helpers.base_config(degraded_loss_pct=True)
        bad_cases.append(cfg)
        cfg = helpers.base_config(mass_guard={"min_managed_proxies": True, "min_affected_proxies": 2})
        bad_cases.append(cfg)
        for cfg in bad_cases:
            with self.assertRaises(ConfigError):
                validate_config_data(cfg)

    def test_duplicate_keys_nan_infinity(self):
        cfg_text = json.dumps(helpers.base_config())
        dup = cfg_text[:-1] + ', "schema_version": 1}'
        path = self._write_raw(dup)
        with self.assertRaises(ConfigError) as ctx:
            load_config(path)
        self.assertEqual(ctx.exception.code, "CONFIG_DUPLICATE_KEY")
        for bad in ("NaN", "Infinity", "-Infinity"):
            text = json.dumps(helpers.base_config()).replace('"degraded_loss_pct": 5', '"degraded_loss_pct": ' + bad)
            path = self._write_raw(text)
            with self.assertRaises(ConfigError) as ctx:
                load_config(path)
            self.assertEqual(ctx.exception.code, "CONFIG_INVALID_CONSTANT")

    def test_url_credentials_rejected(self):
        cfg = helpers.base_config()
        cfg["mihomo"]["api_base"] = "http://user:pass@127.0.0.1:9090"
        with self.assertRaises(ConfigError) as ctx:
            validate_config_data(cfg)
        self.assertEqual(ctx.exception.code, "CONFIG_URL_CREDENTIALS")
        cfg = helpers.base_config()
        cfg["health_policy"]["targets"][0]["url"] = "https://user:pass@example.invalid/204"
        with self.assertRaises(ConfigError) as ctx:
            validate_config_data(cfg)
        self.assertEqual(ctx.exception.code, "CONFIG_URL_CREDENTIALS")

    def test_cli_config_validate_json(self):
        good = os.path.join(os.path.dirname(__file__), "fixtures", "healthy_config.json")
        code, out, err = helpers.run_cli(["config", "validate", "--config", good, "--json"])
        self.assertEqual(code, 0)
        self.assertTrue(helpers.parse_json(out)["valid"])
        self.assertEqual(err, "")
        bad_cfg = helpers.base_config(mode="http")
        bad = helpers.write_json(self.tmp, "bad.json", bad_cfg)
        code, out, err = helpers.run_cli(["config", "validate", "--config", bad, "--json"])
        self.assertEqual(code, 2)
        parsed = helpers.parse_json(out)
        self.assertFalse(parsed["valid"])
        self.assertEqual(parsed["errors"][0]["code"], "CONFIG_UNSUPPORTED_MODE")
        self.assertNotIn("traceback", out.lower())
        self.assertNotIn("traceback", err.lower())


if __name__ == "__main__":
    unittest.main()
