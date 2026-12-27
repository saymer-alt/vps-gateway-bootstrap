"""MVP-2 passive transport, safety and integration tests (M2-T09..T15, T18, T20, T21, T24..T32)."""
import json
import os
import sqlite3
import tempfile
import time
import shutil
import unittest
from unittest import mock

import helpers as base_helpers
import helpers_m2 as h2
from wem.config import ConfigError, load_config
from wem.http_client import PassiveClient
from wem.models import ApiError, StorageError
from wem.monitor import run_monitor_once
from wem import storage
from wem.status_live import build_status_report

SEC = 1000000000


def _passive_cfg(tmpdir, server_port, allowlist=None, monitor=None, secret_ref=None, max_response_bytes=None, timeout_ms=2000):
    cfg = h2.make_config(
        tmpdir,
        mode="passive",
        api_base="http://127.0.0.1:%d" % server_port,
        allowlist=allowlist,
        monitor=monitor,
        secret_ref=secret_ref,
        max_response_bytes=max_response_bytes,
    )
    cfg["mihomo"]["api_timeout_ms"] = timeout_ms
    return cfg


class TransportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wem-m2-transport-")
        self.base = 1798560000 * SEC

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _entries(self, base=None, count=5, delay=20):
        base = base or self.base
        return [h2.history_entry(delay, base - (50 - i * 10) * SEC) for i in range(count)]

    def _proxies(self, base=None, alive=True, history=None, group_now=None):
        entries = history if history is not None else self._entries(base)
        return {
            h2.WG_A: h2.make_proxy(name=h2.WG_A, history=entries, alive=alive),
            h2.WG_B: h2.make_proxy(name=h2.WG_B, history=self._entries(base), alive=True),
            "SYNTH-EXIT": h2.make_group(members=[h2.WG_A, h2.WG_B], now=group_now or h2.WG_A),
        }

    def _run_live(self, cfg, now=None):
        cfg_path = h2.write_json(self.tmp, "config.json", cfg)
        config = load_config(cfg_path)
        return run_monitor_once(config, live=True, now_ns=now or self.base)

    def _client(self, server, secret=None, timeout_ms=2000, max_bytes=1048576):
        return PassiveClient(server.base_url, timeout_ms, max_bytes, secret)

    # M2-T09 API timeout
    def test_T09_api_timeout(self):
        server = h2.SyntheticMihomoServer(proxies=self._proxies())
        server.delay_s = 0.5
        try:
            cfg = _passive_cfg(self.tmp, server.port, monitor={"min_samples": 2}, timeout_ms=100)
            result = self._run_live(cfg)
        finally:
            server.close()
        self.assertEqual(result["exit_code"], 4)
        self.assertEqual(result["api"]["error_code"], "API_TIMEOUT")
        self.assertEqual(result["proxies"][0]["state"], "UNKNOWN")
        conn = storage.open_db(cfg["storage"]["db_path"], readonly=True)
        try:
            self.assertEqual(storage.count_table(conn, "observations"), 0)
            self.assertEqual(storage.count_table(conn, "api_failures"), 1)
        finally:
            storage.close_db(conn)

    # M2-T10 auth failure and 403
    def test_T10_auth_failure_and_auth_success(self):
        server = h2.SyntheticMihomoServer(proxies=self._proxies(), auth_secret="correct-secret")
        try:
            cfg_bad = _passive_cfg(self.tmp, server.port, secret_ref={"type": "file", "path": h2.write_secret(self.tmp, "wrong-secret\n", name="wrong")}, monitor={"min_samples": 2})
            bad = self._run_live(cfg_bad)
            self.assertEqual(bad["exit_code"], 4)
            self.assertEqual(bad["api"]["error_code"], "API_AUTH_ERROR")
            cfg_good = _passive_cfg(self.tmp, server.port, secret_ref={"type": "file", "path": h2.write_secret(self.tmp, "correct-secret\n", name="good")}, monitor={"min_samples": 2})
            good = self._run_live(cfg_good)
            self.assertEqual(good["exit_code"], 0)
            self.assertTrue(any(r["auth_ok"] for r in server.requests))
            # 403 mapping
            server.auth_secret = None
            server.status_override["/proxies"] = 403
            cfg_403 = _passive_cfg(self.tmp, server.port, monitor={"min_samples": 2})
            r403 = self._run_live(cfg_403)
            self.assertEqual(r403["api"]["error_code"], "API_FORBIDDEN")
            self.assertEqual(r403["exit_code"], 4)
        finally:
            server.close()

    # M2-T11 malformed JSON
    def test_T11_malformed_json(self):
        for body in ("{bad", '{"proxies": {}, "proxies": {}}', '{"meta": true, "version": NaN}'):
            tmp = tempfile.mkdtemp(prefix="wem-m2-malformed-")
            server = h2.SyntheticMihomoServer(proxies=self._proxies())
            server.malformed_body = body
            try:
                cfg = _passive_cfg(tmp, server.port, monitor={"min_samples": 2})
                result = self._run_live(cfg)
                self.assertEqual(result["api"]["error_code"], "API_MALFORMED")
                self.assertEqual(result["exit_code"], 4)
                conn = storage.open_db(cfg["storage"]["db_path"], readonly=True)
                try:
                    self.assertEqual(storage.count_table(conn, "observations"), 0)
                finally:
                    storage.close_db(conn)
            finally:
                server.close()
                shutil.rmtree(tmp, ignore_errors=True)

    # M2-T12 oversized response
    def test_T12_oversized_response(self):
        server = h2.SyntheticMihomoServer(proxies=self._proxies())
        server.oversized_body = '{"proxies": {"x": "' + ("a" * 70000) + '"}}'
        try:
            cfg = _passive_cfg(self.tmp, server.port, max_response_bytes=65536, monitor={"min_samples": 2})
            result = self._run_live(cfg)
        finally:
            server.close()
        self.assertEqual(result["api"]["error_code"], "API_RESPONSE_TOO_LARGE")
        self.assertEqual(result["exit_code"], 4)

    # M2-T13 redirect rejection
    def test_T13_redirect_rejected_without_following(self):
        target = h2.SyntheticMihomoServer(proxies=self._proxies())
        server = h2.SyntheticMihomoServer(proxies=self._proxies())
        server.redirect_to = target.base_url + "/version"
        try:
            cfg = _passive_cfg(self.tmp, server.port, monitor={"min_samples": 2})
            result = self._run_live(cfg)
            self.assertEqual(result["api"]["error_code"], "API_REDIRECT_REJECTED")
            self.assertEqual(result["exit_code"], 4)
            self.assertEqual(len(target.requests), 0)
        finally:
            server.close()
            target.close()

    # M2-T14 env proxy bypass
    def test_T14_env_proxy_ignored(self):
        sentinel = h2.SyntheticMihomoServer(proxies={})
        api = h2.SyntheticMihomoServer(proxies=self._proxies())
        env = {"http_proxy": sentinel.base_url, "https_proxy": sentinel.base_url, "HTTP_PROXY": sentinel.base_url, "HTTPS_PROXY": sentinel.base_url, "ALL_PROXY": sentinel.base_url}
        try:
            with mock.patch.dict(os.environ, env, clear=False):
                cfg = _passive_cfg(self.tmp, api.port, monitor={"min_samples": 2})
                result = self._run_live(cfg)
            self.assertEqual(result["exit_code"], 0)
            self.assertEqual(len(sentinel.requests), 0)
            self.assertGreaterEqual(len(api.requests), 2)
        finally:
            api.close()
            sentinel.close()

    # M2-T15 secret redaction
    def test_T15_secret_redaction_everywhere(self):
        secret = h2.SYNTH_SECRET
        server = h2.SyntheticMihomoServer(proxies=self._proxies(), auth_secret=secret)
        secret_path = h2.write_secret(self.tmp, secret + "\n", name="secret")
        try:
            cfg = _passive_cfg(self.tmp, server.port, secret_ref={"type": "file", "path": secret_path}, monitor={"min_samples": 2})
            result = self._run_live(cfg)
            self.assertEqual(result["exit_code"], 0)
            self.assertNotIn(secret, json.dumps(result))
            conn = storage.open_db(cfg["storage"]["db_path"], readonly=True)
            try:
                rows = [dict(r) for r in conn.execute("SELECT * FROM monitor_runs").fetchall()]
                self.assertNotIn(secret, json.dumps(rows))
            finally:
                storage.close_db(conn)
            with open(cfg["storage"]["db_path"], "rb") as fh:
                db_bytes = fh.read()
            self.assertNotIn(secret.encode(), db_bytes)
            # error paths also must not echo the secret
            server.auth_secret = "different-secret"
            bad = self._run_live(cfg)
            self.assertEqual(bad["api"]["error_code"], "API_AUTH_ERROR")
            self.assertNotIn(secret, json.dumps(bad))
        finally:
            server.close()

    # M2-T26 passive method/path allowlist
    def test_T26_passive_method_path_allowlist(self):
        server = h2.SyntheticMihomoServer(proxies=self._proxies())
        try:
            cfg = _passive_cfg(self.tmp, server.port, monitor={"min_samples": 2})
            self._run_live(cfg)
            self.assertEqual([(r["method"], r["path"]) for r in server.requests],
                             [("GET", "/version"), ("GET", "/proxies")])
            client = self._client(server)
            for bad_path in ("/proxies/WG-A/delay", "/group/SYNTH-EXIT/delay", "/configs", "/cache/dns/flush", "/dns/query", "/version?x=1"):
                with self.assertRaises(ApiError) as ctx:
                    client._request(bad_path, "proxies")
                self.assertEqual(ctx.exception.code, "API_FORBIDDEN_PATH")
            # targeted fallback path is allowed and URL-escaped
            self.assertEqual(client.get_proxy(h2.WG_A)["name"], h2.WG_A)
            self.assertEqual(server.requests[-1]["path"], "/proxies/WG-A")
        finally:
            server.close()

    # M2-T27 absence of Mihomo mutations
    def test_T27_absence_of_mihomo_changes(self):
        server = h2.SyntheticMihomoServer(proxies=self._proxies())
        before = json.dumps(server.proxies, sort_keys=True)
        try:
            cfg = _passive_cfg(self.tmp, server.port, monitor={"min_samples": 2})
            result = self._run_live(cfg)
            self.assertFalse(result["automatic_changes_allowed"])
            self.assertTrue(all(r["method"] == "GET" for r in server.requests))
            self.assertTrue(all(r["path"] in ("/version", "/proxies") for r in server.requests))
            self.assertEqual(json.dumps(server.proxies, sort_keys=True), before)
            # source scan: active endpoint literals remain confined to http_client.py
            # (MVP-4 ActiveMaintenanceClient); no other production module may contain them.
            wem_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "wem")
            for name in os.listdir(wem_dir):
                if not name.endswith(".py") or name == "http_client.py":
                    continue
                with open(os.path.join(wem_dir, name), encoding="utf-8") as fh:
                    text = fh.read()
                for literal in ("/delay", "/group/", "/configs", "/cache/", "/dns/", "flush", "PUT "):
                    self.assertNotIn(literal, text, "%s:%s" % (name, literal))
        finally:
            server.close()

    # M2-T28 API version incompatible/unknown
    def test_T28_api_version_incompatible_and_unknown(self):
        server = h2.SyntheticMihomoServer(version="v1.19.35", proxies=self._proxies())
        try:
            cfg = _passive_cfg(self.tmp, server.port, monitor={"min_samples": 2})
            result = self._run_live(cfg)
            self.assertEqual(result["api"]["error_code"], "API_VERSION_INCOMPATIBLE")
            self.assertEqual(result["exit_code"], 4)
            self.assertEqual([r["path"] for r in server.requests], ["/version"])
            server.version = ""
            result2 = self._run_live(cfg)
            self.assertEqual(result2["api"]["error_code"], "API_VERSION_UNKNOWN")
        finally:
            server.close()

    # M2-T29 status mapping 404/429/500/503
    def test_T29_http_status_mapping(self):
        expected = {404: "API_NOT_FOUND", 429: "API_RATE_LIMITED", 500: "API_INTERNAL_ERROR", 503: "API_UNAVAILABLE"}
        for status, code in expected.items():
            tmp = tempfile.mkdtemp(prefix="wem-m2-status-")
            server = h2.SyntheticMihomoServer(proxies=self._proxies())
            server.status_override["/proxies"] = status
            try:
                cfg = _passive_cfg(tmp, server.port, monitor={"min_samples": 2})
                result = self._run_live(cfg)
                self.assertEqual(result["api"]["error_code"], code)
                self.assertEqual(result["exit_code"], 4)
                conn = storage.open_db(cfg["storage"]["db_path"], readonly=True)
                try:
                    self.assertEqual(storage.count_table(conn, "api_failures"), 1)
                    self.assertEqual(storage.count_table(conn, "observations"), 0)
                finally:
                    storage.close_db(conn)
            finally:
                server.close()
                shutil.rmtree(tmp, ignore_errors=True)

    # M2-T31 secret file safety
    def test_T31_secret_file_safety(self):
        from wem.secret import read_secret
        good = h2.write_secret(self.tmp, h2.SYNTH_SECRET, mode=0o600, name="good")
        self.assertEqual(read_secret("file", good), h2.SYNTH_SECRET)
        self.assertIsNone(read_secret("none", ""))
        world = h2.write_secret(self.tmp, h2.SYNTH_SECRET, mode=0o644, name="world")
        with self.assertRaises(ConfigError) as ctx:
            read_secret("file", world)
        self.assertEqual(ctx.exception.code, "SECRET_PERMISSIONS")
        empty = h2.write_secret(self.tmp, "\n", mode=0o600, name="empty")
        with self.assertRaises(ConfigError) as ctx2:
            read_secret("file", empty)
        self.assertEqual(ctx2.exception.code, "SECRET_EMPTY")
        big = h2.write_secret(self.tmp, "x" * 5000, mode=0o600, name="big")
        with self.assertRaises(ConfigError):
            read_secret("file", big)
        link = os.path.join(self.tmp, "link-secret")
        os.symlink(good, link)
        with self.assertRaises(ConfigError) as ctx3:
            read_secret("file", link)
        self.assertEqual(ctx3.exception.code, "SECRET_SYMLINK")
        # explicit no-auth sends no Authorization header
        server = h2.SyntheticMihomoServer(proxies=self._proxies())
        try:
            cfg = _passive_cfg(self.tmp, server.port, secret_ref={"type": "none"}, monitor={"min_samples": 2})
            self._run_live(cfg)
            self.assertTrue(all(not r["auth_present"] for r in server.requests))
        finally:
            server.close()

    # M2-T18 DB lock (write transaction busy) and lock file overlap
    def test_T18_database_lock_and_overlap(self):
        server = h2.SyntheticMihomoServer(proxies=self._proxies())
        try:
            cfg = _passive_cfg(self.tmp, server.port, monitor={"min_samples": 2})
            cfg_path = h2.write_json(self.tmp, "config.json", cfg)
            config = load_config(cfg_path)
            # initialize DB normally first
            result = run_monitor_once(config, live=True, now_ns=self.base)
            self.assertEqual(result["exit_code"], 0)
            db_path = cfg["storage"]["db_path"]
            holder = sqlite3.connect(db_path, isolation_level=None)
            try:
                holder.execute("BEGIN IMMEDIATE")
                old_busy = storage.BUSY_TIMEOUT_MS
                storage.BUSY_TIMEOUT_MS = 100
                try:
                    conn2 = storage.open_db(db_path, readonly=False)
                    try:
                        with self.assertRaises(StorageError) as ctx:
                            with storage.write_transaction(conn2):
                                storage.insert_monitor_run(conn2, self.base, self.base, "OK", "AVAILABLE", "v1.19.36", None, None, 0, 0, "fp")
                        self.assertIn(ctx.exception.code, ("STORAGE_LOCKED", "STORAGE_ERROR"))
                    finally:
                        storage.close_db(conn2)
                finally:
                    storage.BUSY_TIMEOUT_MS = old_busy
                holder.execute("ROLLBACK")
            finally:
                holder.close()
            # overlap via lock file: second run must skip safely with exit 0
            lock_fd = storage.acquire_lock(cfg["storage"]["lock_path"])
            self.assertIsNotNone(lock_fd)
            try:
                skipped = run_monitor_once(config, live=True, now_ns=self.base + 1 * SEC)
                self.assertEqual(skipped["outcome"], "SKIPPED_OVERLAP")
                self.assertEqual(skipped["exit_code"], 0)
            finally:
                storage.release_lock(lock_fd)
        finally:
            server.close()

    # M2-T20 concurrent monitor runs (lock file)
    def test_T20_concurrent_monitor_runs_serialized_by_lock(self):
        server = h2.SyntheticMihomoServer(proxies=self._proxies())
        try:
            cfg = _passive_cfg(self.tmp, server.port, monitor={"min_samples": 2})
            os.makedirs(os.path.dirname(cfg["storage"]["lock_path"]), 0o700, exist_ok=True)
            cfg_path = h2.write_json(self.tmp, "config.json", cfg)
            config = load_config(cfg_path)
            first = storage.acquire_lock(cfg["storage"]["lock_path"])
            self.assertIsNotNone(first)
            try:
                second_fd = storage.acquire_lock(cfg["storage"]["lock_path"])
                self.assertIsNone(second_fd)
            finally:
                storage.release_lock(first)
            result = run_monitor_once(config, live=True, now_ns=self.base)
            self.assertEqual(result["exit_code"], 0)
            conn = storage.open_db(cfg["storage"]["db_path"], readonly=True)
            try:
                self.assertEqual(storage.count_table(conn, "monitor_runs"), 1)
            finally:
                storage.close_db(conn)
        finally:
            server.close()

    # M2-T21 multi-instance isolation
    def test_T21_multi_instance_isolation(self):
        tmp1 = tempfile.mkdtemp(prefix="wem-m2-inst1-")
        tmp2 = tempfile.mkdtemp(prefix="wem-m2-inst2-")
        server = h2.SyntheticMihomoServer(proxies={
            h2.WG_A: h2.make_proxy(name=h2.WG_A, history=self._entries()),
            "SYNTH-EXIT": h2.make_group(members=[h2.WG_A]),
        })
        failing = h2.SyntheticMihomoServer(proxies=self._proxies())
        failing.status_override["/proxies"] = 503
        try:
            cfg1 = _passive_cfg(tmp1, server.port, allowlist=[{"name": h2.WG_A, "transport": "wireguard", "path_kind": "direct", "profile": "DIRECT-WG", "generation": "g1"}], monitor={"min_samples": 2})
            cfg1["instance_id"] = "instance-one"
            cfg2 = _passive_cfg(tmp2, failing.port, allowlist=[{"name": h2.WG_B, "transport": "wireguard", "path_kind": "direct", "profile": "DIRECT-WG", "generation": "g1"}], monitor={"min_samples": 2})
            cfg2["instance_id"] = "instance-two"
            r1 = run_monitor_once(load_config(h2.write_json(tmp1, "config.json", cfg1)), live=True, now_ns=self.base)
            r2 = run_monitor_once(load_config(h2.write_json(tmp2, "config.json", cfg2)), live=True, now_ns=self.base)
            self.assertEqual(r1["exit_code"], 0)
            self.assertEqual(r2["exit_code"], 4)
            conn1 = storage.open_db(cfg1["storage"]["db_path"], readonly=True)
            conn2 = storage.open_db(cfg2["storage"]["db_path"], readonly=True)
            try:
                obs1 = storage.fetch_observations(conn1, "instance-one")
                self.assertTrue(all(o["proxy_name"] == h2.WG_A for o in obs1))
                self.assertEqual(storage.count_table(conn2, "observations"), 0)
                self.assertEqual(storage.count_table(conn1, "api_failures"), 0)
                self.assertEqual(storage.count_table(conn2, "api_failures"), 1)
            finally:
                storage.close_db(conn1)
                storage.close_db(conn2)
        finally:
            server.close()
            failing.close()
            shutil.rmtree(tmp1, ignore_errors=True)
            shutil.rmtree(tmp2, ignore_errors=True)

    # M2-T24 simultaneous degradation
    def test_T24_simultaneous_degradation_summary_no_auto_action(self):
        bad = [h2.history_entry(0 if i < 8 else 20, self.base - (50 - i * 5) * SEC) for i in range(10)]
        good = self._entries(count=5)
        server = h2.SyntheticMihomoServer(proxies={
            h2.WG_A: h2.make_proxy(name=h2.WG_A, history=bad),
            h2.WG_B: h2.make_proxy(name=h2.WG_B, history=bad),
            h2.WG_C: h2.make_proxy(name=h2.WG_C, history=good),
            "SYNTH-EXIT": h2.make_group(members=[h2.WG_A, h2.WG_B, h2.WG_C]),
        })
        try:
            cfg = _passive_cfg(self.tmp, server.port, allowlist=[
                {"name": h2.WG_A, "transport": "wireguard", "path_kind": "direct", "profile": "DIRECT-WG", "generation": "g1"},
                {"name": h2.WG_B, "transport": "wireguard", "path_kind": "direct", "profile": "DIRECT-WG", "generation": "g1"},
                {"name": h2.WG_C, "transport": "wireguard", "path_kind": "direct", "profile": "DIRECT-WG", "generation": "g1"},
            ], monitor={"min_samples": 2})
            result = self._run_live(cfg)
            self.assertEqual(result["exit_code"], 3)
            self.assertEqual(result["overall_state"], "DEGRADED")
            self.assertTrue(result["degradation_summary"]["common_degradation"])
            states = {p["name"]: p["state"] for p in result["proxies"]}
            self.assertEqual(states[h2.WG_A], "DEGRADED")
            self.assertEqual(states[h2.WG_B], "DEGRADED")
            self.assertFalse(result["automatic_changes_allowed"])
        finally:
            server.close()

    # M2-T25 fallback selection changes and reserve
    def test_T25_fallback_selection_changes_and_reserve(self):
        proxies = self._proxies(base=self.base, group_now=h2.WG_A)
        # extra state for reserve evaluation on WG-B
        proxies[h2.WG_B]["extra"] = {h2.SYNTH_TARGET: {"alive": True, "history": [h2.history_entry(25, self.base - 10 * SEC)]}}
        server = h2.SyntheticMihomoServer(proxies=proxies)
        try:
            cfg = _passive_cfg(self.tmp, server.port, monitor={"min_samples": 2})
            cfg_path = h2.write_json(self.tmp, "config.json", cfg)
            config = load_config(cfg_path)
            r1 = run_monitor_once(config, live=True, now_ns=self.base)
            self.assertEqual(r1["selected_exit"]["selected"], h2.WG_A)
            self.assertEqual(r1["reserve"]["state"], "AVAILABLE")
            proxies2 = self._proxies(base=self.base + 30 * SEC, group_now=h2.WG_B)
            proxies2[h2.WG_B]["extra"] = {h2.SYNTH_TARGET: {"alive": True, "history": [h2.history_entry(25, self.base + 20 * SEC)]}}
            server.proxies = proxies2
            r2 = run_monitor_once(config, live=True, now_ns=self.base + 30 * SEC)
            self.assertEqual(r2["selected_exit"]["selected"], h2.WG_B)
            conn = storage.open_db(cfg["storage"]["db_path"], readonly=True)
            try:
                changes = conn.execute("SELECT previous_selected, new_selected FROM selected_exit_changes").fetchall()
                self.assertEqual(len(changes), 1)
                self.assertEqual((changes[0][0], changes[0][1]), (h2.WG_A, h2.WG_B))
            finally:
                storage.close_db(conn)
        finally:
            server.close()

    # M2-T30 config destination/mode rejection before socket
    def test_T30_config_destination_and_mode_rejections(self):
        from wem.config import validate_config_data
        bad_urls = [
            "http://192.0.2.10:9090",
            "https://127.0.0.1:9090",
            "http://user:pass@127.0.0.1:9090",
            "http://127.0.0.1:9090/path",
            "http://127.0.0.1:9090?x=1",
            "http://127.0.0.1",
        ]
        for url in bad_urls:
            cfg = h2.make_config(self.tmp, mode="passive", api_base=url)
            with self.assertRaises(ConfigError) as ctx:
                validate_config_data(cfg)
            self.assertIn(ctx.exception.code, ("CONFIG_API_DESTINATION_NOT_ALLOWED", "CONFIG_INVALID_URL", "CONFIG_URL_CREDENTIALS"))
        cfg = h2.make_config(self.tmp, mode="passive", api_base="http://127.0.0.1:9090")
        cfg["mihomo"]["mode"] = "http"
        with self.assertRaises(ConfigError) as ctx:
            validate_config_data(cfg)
        self.assertEqual(ctx.exception.code, "CONFIG_UNSUPPORTED_MODE")
        code, out, err = base_helpers.run_cli(["monitor", "once", "--config", h2.write_json(self.tmp, "config.json", h2.make_config(self.tmp, mode="mock")), "--mock-fixture", "x"])
        # mock fixture missing is fixture read error exit 2, no socket
        self.assertEqual(code, 2)
        code2, out2, err2 = base_helpers.run_cli(["monitor", "once", "--config", h2.write_json(self.tmp, "config-mock.json", h2.make_config(self.tmp, mode="mock")), "--live"])
        self.assertEqual(code2, 2)
        code3, out3, err3 = base_helpers.run_cli(["monitor", "once", "--config", h2.write_json(self.tmp, "config.json", h2.make_config(self.tmp, mode="mock")), "--live", "--db", "/tmp/x"])
        self.assertEqual(code3, 2)

    # M2-T32 schema/migration guard and corruption
    def test_T32_schema_guard_and_corruption(self):
        cfg = h2.make_config(self.tmp)
        db_path = cfg["storage"]["db_path"]
        conn = storage.open_db(db_path, readonly=False, create_parent=True)
        conn.execute("PRAGMA user_version = 99")
        storage.close_db(conn)
        with self.assertRaises(StorageError) as ctx:
            storage.open_db(db_path, readonly=True)
        self.assertEqual(ctx.exception.code, "STORAGE_SCHEMA_UNSUPPORTED")
        corrupt = os.path.join(self.tmp, "corrupt.sqlite3")
        with open(corrupt, "wb") as fh:
            fh.write(b"not a sqlite database at all")
        with self.assertRaises(StorageError) as ctx2:
            storage.open_db(corrupt, readonly=True)
        self.assertIn(ctx2.exception.code, ("STORAGE_CORRUPT", "STORAGE_ERROR", "STORAGE_NOT_INITIALIZED"))
        # connection refused maps to transport error, no endpoint blame
        tmp_ref = tempfile.mkdtemp(prefix="wem-m2-refused-")
        try:
            cfg_ref = _passive_cfg(tmp_ref, 9, monitor={"min_samples": 2})
            result = self._run_live(cfg_ref)
        finally:
            shutil.rmtree(tmp_ref, ignore_errors=True)
        self.assertEqual(result["exit_code"], 4)
        self.assertIn(result["api"]["error_code"], ("API_TRANSPORT_ERROR", "API_TIMEOUT"))
        self.assertEqual(result["proxies"][0]["state"], "UNKNOWN")


if __name__ == "__main__":
    unittest.main()
