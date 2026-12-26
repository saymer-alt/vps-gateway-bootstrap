import os
import tempfile
import unittest

import helpers


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wem-test-cli-")
        self.cfg = helpers.write_json(self.tmp, "config.json", helpers.base_config())
        self.fixture = helpers.write_json(self.tmp, "fixture.json", helpers.healthy_fixture())

    def test_help_and_version(self):
        code, out, err = helpers.run_cli(["help"])
        self.assertEqual(code, 0)
        self.assertIn("usage: wem", out.lower())
        code, out, err = helpers.run_cli(["--help"])
        self.assertEqual(code, 0)
        self.assertIn("usage: wem", out.lower())
        code, out, err = helpers.run_cli(["version"])
        self.assertEqual(code, 0)
        self.assertIn("0.3.0-mvp3", out)
        code, out, err = helpers.run_cli(["--version"])
        self.assertEqual(code, 0)
        self.assertIn("0.3.0-mvp3", out)

    def test_config_validate_smoke(self):
        code, out, err = helpers.run_cli(["config", "validate", "--config", self.cfg, "--json"])
        self.assertEqual(code, 0)
        self.assertTrue(helpers.parse_json(out)["valid"])
        code, out, err = helpers.run_cli(["--config", self.cfg, "config", "validate", "--json"])
        self.assertEqual(code, 0)

    def test_option_placement_both_ways(self):
        code1, out1, err1 = helpers.run_cli(["--config", self.cfg, "--json", "status", "--mihomo-fixture", self.fixture])
        self.assertEqual(code1, 0, err1)
        report1 = helpers.parse_json(out1)
        code2, out2, err2 = helpers.run_cli(["status", "--config", self.cfg, "--json", "--mihomo-fixture", self.fixture])
        self.assertEqual(code2, 0, err2)
        report2 = helpers.parse_json(out2)
        self.assertEqual(report1["overall_state"], "HEALTHY")
        self.assertEqual(report2["overall_state"], "HEALTHY")
        self.assertFalse(report2["automatic_changes_allowed"])
        self.assertEqual(report2["schema_version"], 1)
        self.assertEqual(report2["tool"], "wem")
        self.assertEqual(report2["tool_version"], "0.3.0-mvp3")
        self.assertEqual(len(report2["proxies"]), 1)

    def test_status_human_output(self):
        code, out, err = helpers.run_cli(["status", "--config", self.cfg, "--mihomo-fixture", self.fixture])
        self.assertEqual(code, 0)
        self.assertIn("Overall: HEALTHY", out)
        self.assertIn("Automatic changes allowed: false", out)
        self.assertIn("NOT PRODUCTION READY", out)
        self.assertEqual(err, "")

    def test_invalid_inputs_exit_codes(self):
        code, out, err = helpers.run_cli(["status", "--config", self.cfg, "--mihomo-fixture", os.path.join(self.tmp, "missing.json")])
        self.assertEqual(code, 2)
        self.assertNotIn("Traceback", err)
        bad_fixture = helpers.write_text(self.tmp, "bad-fixture.json", "{not json")
        code, out, err = helpers.run_cli(["status", "--config", self.cfg, "--mihomo-fixture", bad_fixture])
        self.assertEqual(code, 2)
        self.assertNotIn("Traceback", err)
        code, out, err = helpers.run_cli(["unknown-command"])
        self.assertEqual(code, 2)

    def test_status_without_config_exit_2(self):
        code, out, err = helpers.run_cli(["status", "--mihomo-fixture", self.fixture])
        self.assertEqual(code, 2)
        self.assertIn("CONFIG_REQUIRED", err)


if __name__ == "__main__":
    unittest.main()
