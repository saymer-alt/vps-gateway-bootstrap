import ast
import builtins
import json
import os
import tempfile
import unittest
from unittest import mock

import helpers
from wem.cli import run
from wem.mihomo_mock import MockMihomo


class SafetyTripwireTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wem-test-safety-")
        self.pkg_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "wem")

    def _py_files(self):
        return [os.path.join(self.pkg_dir, n) for n in sorted(os.listdir(self.pkg_dir)) if n.endswith(".py")]

    def test_no_network_or_subprocess_imports_or_calls(self):
        forbidden_modules = {"socket", "http", "subprocess", "requests", "ssl", "ftplib", "smtplib"}
        forbidden_calls = {"system", "popen", "spawn", "execv", "execl", "eval", "exec"}
        # Network imports are allowed only in http_client.py; subprocess imports only in
        # the bounded Scout runner. M4-03 adds a locally restricted AF_UNIX config broker
        # socket in config_broker.py (verified below to reference AF_UNIX only, no
        # AF_INET/AF_INET6/HTTP). All other production modules remain network-free.
        network_allowed_files = {"http_client.py"}
        unix_socket_allowed_files = {"config_broker.py"}
        subprocess_allowed_files = {"scout_runner.py"}
        for path in self._py_files():
            base = os.path.basename(path)
            with open(path, "r", encoding="utf-8") as fh:
                tree = ast.parse(fh.read(), filename=path)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        if top == "subprocess":
                            self.assertIn(base, subprocess_allowed_files, path)
                        elif top == "socket":
                            self.assertIn(base, unix_socket_allowed_files, path)
                        elif not (base in network_allowed_files and top == "http"):
                            self.assertNotIn(top, forbidden_modules, path)
                        if top == "urllib":
                            self.assertEqual(alias.name, "urllib.parse", path)
                elif isinstance(node, ast.ImportFrom):
                    mod = node.module or ""
                    top = mod.split(".")[0]
                    if top == "subprocess":
                        self.assertIn(base, subprocess_allowed_files, path)
                    elif top == "socket":
                        self.assertIn(base, unix_socket_allowed_files, path)
                    elif not (base in network_allowed_files and top == "http"):
                        self.assertNotIn(top, forbidden_modules, path)
                    if top == "urllib":
                        self.assertEqual(mod, "urllib.parse", path)
                if base in subprocess_allowed_files and isinstance(node, ast.Call):
                    if isinstance(node.func, ast.Attribute) and node.func.attr in ("run", "Popen", "call", "check_call", "check_output"):
                        for kw in node.keywords:
                            if kw.arg == "shell":
                                self.assertIsInstance(kw.value, ast.Constant)
                                self.assertFalse(kw.value.value)
                    if isinstance(node.func, ast.Attribute) and node.func.attr == "Popen":
                        for kw in node.keywords:
                            if kw.arg == "shell":
                                self.assertIsInstance(kw.value, ast.Constant)
                                self.assertFalse(kw.value.value)
                elif isinstance(node, ast.Call):
                    fn = node.func
                    if isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name):
                        if fn.value.id == "os" and fn.attr in forbidden_calls:
                            self.fail("forbidden os call %s in %s" % (fn.attr, path))

    def test_mock_only_allowed_calls_and_no_forbidden_methods(self):
        fixture = helpers.write_json(self.tmp, "fixture.json", helpers.healthy_fixture())
        mock_transport = MockMihomo(fixture)
        self.assertTrue(mock_transport.get_version().ok)
        self.assertTrue(mock_transport.get_proxies().ok)
        self.assertTrue(mock_transport.get_proxy(helpers.WG1).ok)
        self.assertEqual(mock_transport.delay(helpers.WG1, helpers.TARGET1, 3000, "204").kind, "DELAY_OK")
        calls = mock_transport.calls
        self.assertEqual(calls[0], ("version",))
        self.assertEqual(calls[1], ("proxies",))
        self.assertTrue(all(c[0] in ("version", "proxies", "proxy", "delay") for c in calls))
        for name in ("reload", "put_config", "delete_proxy", "group_delay", "dns_query", "flush_cache"):
            self.assertFalse(hasattr(mock_transport, name))
        self.assertEqual(calls[-1][0], "delay")
        self.assertEqual(calls[-1][4], "204")

    def test_automatic_changes_allowed_always_false(self):
        fixture = helpers.write_json(self.tmp, "fixture.json", helpers.healthy_fixture())
        cfg = helpers.write_json(self.tmp, "config.json", helpers.base_config())
        code, out, err = helpers.run_cli(["status", "--config", cfg, "--mihomo-fixture", fixture, "--json"])
        self.assertEqual(code, 0)
        parsed = helpers.parse_json(out)
        self.assertFalse(parsed["automatic_changes_allowed"])
        self.assertFalse(parsed["mass_guard"]["active"])
        # Source invariant: no production module sets the flag to True.
        for path in self._py_files():
            with open(path, "r", encoding="utf-8") as fh:
                text = fh.read()
            self.assertNotIn('"automatic_changes_allowed": True', text)
            self.assertNotIn("automatic_changes_allowed = True", text)

    def test_http_mode_rejected_before_secret_read(self):
        sentinel = os.path.join(self.tmp, "secret-sentinel")
        with open(sentinel, "w", encoding="utf-8") as fh:
            fh.write("SENTINEL_SECRET_WEM03")
        cfg = helpers.base_config(mode="http")
        cfg["mihomo"]["secret_ref"] = {"type": "file", "path": sentinel}
        cfg_path = helpers.write_json(self.tmp, "config-http.json", cfg)
        opened = []
        real_open = builtins.open

        def tracked_open(file, *args, **kwargs):
            opened.append(str(file))
            return real_open(file, *args, **kwargs)

        with mock.patch("builtins.open", side_effect=tracked_open):
            code, out, err = helpers.run_cli(["config", "validate", "--config", cfg_path, "--json"])
        self.assertEqual(code, 2)
        self.assertIn("CONFIG_UNSUPPORTED_MODE", out + err)
        self.assertNotIn(sentinel, opened)
        self.assertNotIn("SENTINEL_SECRET_WEM03", out + err)

    def test_status_mock_does_not_read_secret_or_leak_sentinel(self):
        sentinel = os.path.join(self.tmp, "secret-sentinel")
        with open(sentinel, "w", encoding="utf-8") as fh:
            fh.write("SENTINEL_SECRET_WEM03")
        cfg = helpers.base_config()
        cfg["mihomo"]["secret_ref"] = {"type": "file", "path": sentinel}
        cfg_path = helpers.write_json(self.tmp, "config.json", cfg)
        fixture = helpers.write_json(self.tmp, "fixture.json", helpers.healthy_fixture())
        opened = []
        real_open = builtins.open

        def tracked_open(file, *args, **kwargs):
            opened.append(str(file))
            return real_open(file, *args, **kwargs)

        with mock.patch("builtins.open", side_effect=tracked_open):
            code, out, err = helpers.run_cli(["status", "--config", cfg_path, "--mihomo-fixture", fixture, "--json"])
        self.assertEqual(code, 0)
        self.assertNotIn(sentinel, opened)
        self.assertNotIn("SENTINEL_SECRET_WEM03", out + err)

    def test_no_yaml_parser_and_no_config_write(self):
        # MVP-4: PyYAML SafeLoader is allowed only in the dedicated yaml_config module;
        # no other production module may import yaml. The active network/config adapter
        # remains confined to http_client.py and documented adapter modules.
        yaml_allowed_files = {"yaml_config.py"}
        for path in self._py_files():
            base = os.path.basename(path)
            with open(path, "r", encoding="utf-8") as fh:
                text = fh.read()
            if base == "config_broker.py":
                # M4-03: local privileged broker is restricted to AF_UNIX IPC only.
                self.assertIn("AF_UNIX", text)
                self.assertNotIn("AF_INET", text)
                self.assertNotIn("AF_PACKET", text)
                self.assertNotIn("http.client", text)
                self.assertNotIn("HTTPSConnection", text)
            if base not in yaml_allowed_files:
                self.assertNotRegex(text, r"(?m)^\s*(import|from)\s+yaml\b")
            if base == "yaml_config.py":
                self.assertIn("yaml.SafeLoader", text)
                self.assertNotIn("yaml.Loader", text.replace("yaml.SafeLoader", ""))
            for needle in ("/configs", "/cache/", "/group/", "/dns/query", "PUT ", "DELETE "):
                if needle in text and path.endswith("cli.py"):
                    self.fail("forbidden endpoint literal %r in %s" % (needle, path))


if __name__ == "__main__":
    unittest.main()
