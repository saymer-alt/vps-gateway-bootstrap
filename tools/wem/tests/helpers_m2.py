"""Synthetic-only helpers for WEM MVP-2 tests (loopback HTTP server, temp DBs)."""
import copy
import json
import os
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import helpers as base_helpers

WG_A = "WG-A"
WG_B = "WG-B"
WG_C = "WG-C"
SYNTH_TARGET = "https://example.invalid/204"
SYNTH_SECRET = "SYNTH-SECRET-SENTINEL-WEM-M2"


def fmt_rfc3339_ns(ns, offset_minutes=0):
    seconds, rem = divmod(int(ns), 1000000000)
    dt = datetime.fromtimestamp(seconds, tz=timezone.utc)
    if offset_minutes:
        from datetime import timedelta
        dt = dt + timedelta(minutes=offset_minutes)
    text = dt.strftime("%Y-%m-%dT%H:%M:%S")
    if rem:
        text += "." + ("%09d" % rem)
    if offset_minutes == 0:
        return text + "Z"
    sign = "+" if offset_minutes > 0 else "-"
    mins = abs(offset_minutes)
    return text + "%s%02d:%02d" % (sign, mins // 60, mins % 60)


def history_entry(delay, ns):
    return {"time": fmt_rfc3339_ns(ns), "delay": delay}


def make_proxy(name=WG_A, alive=True, history=None, extra=None, proxy_type="WireGuard", dialer="", **fields):
    snap = {
        "name": name,
        "type": proxy_type,
        "id": "synth-id-" + name,
        "alive": alive,
        "history": history if history is not None else [],
        "dialer-proxy": dialer,
    }
    if extra is not None:
        snap["extra"] = extra
    snap.update(fields)
    return snap


def make_group(name="SYNTH-EXIT", members=None, now=None, fixed="", test_url=None, group_type="Fallback"):
    if members is None:
        members = [WG_A, WG_B]
    group = {
        "name": name,
        "type": group_type,
        "now": now or members[0],
        "all": list(members),
        "fixed": fixed,
        "expectedStatus": "*",
        "hidden": False,
        "icon": "",
        "emptyFallback": "COMPATIBLE",
    }
    if test_url is not None:
        group["testUrl"] = test_url
    return group


def make_config(
    tmpdir,
    mode="mock",
    api_base="http://127.0.0.1:9090",
    allowlist=None,
    monitor=None,
    secret_ref=None,
    max_response_bytes=None,
    instance_id="synthetic-instance",
    db_name="state/wem.sqlite3",
    lock_name="state/monitor.lock",
    config_name="config.json",
):
    if allowlist is None:
        allowlist = [{
            "name": WG_A,
            "transport": "wireguard",
            "path_kind": "direct",
            "profile": "DIRECT-WG",
            "generation": "g1",
        }]
    if secret_ref is None:
        secret_ref = {"type": "none"}
    if monitor is None:
        monitor = {}
    mon_defaults = {
        "interval_seconds": 30,
        "default_window": "24h",
        "short_window": "1h",
        "min_samples": 5,
        "stale_after_s": 120,
        "gap_threshold_s": 90,
        "suspect_success_pct": 90,
        "degraded_success_pct": 70,
        "retention_days": 30,
        "exit_group": "SYNTH-EXIT",
    }
    mon_defaults.update(monitor)
    db_path = os.path.join(tmpdir, db_name)
    lock_path = os.path.join(tmpdir, lock_name)
    cfg = {
        "schema_version": 2,
        "instance_id": instance_id,
        "mihomo": {
            "mode": mode,
            "api_base": api_base,
            "secret_ref": secret_ref,
            "api_timeout_ms": 2000,
            "expected_version": "v1.19.36",
        },
        "monitor": mon_defaults,
        "storage": {"db_path": db_path, "lock_path": lock_path},
        "allowlist": allowlist,
        "scout": {"required_schema_version": 1, "expected_version": "0.19.0", "tun_ping_count": None},
        "health_policy": {
            "targets": [{"url": SYNTH_TARGET, "expected_status": [204]}],
            "repeats": 3,
            "request_timeout_ms": 3000,
            "failed_confirmations": 3,
            "degraded_loss_pct": 5,
            "freshness_max_age_s": 21600,
        },
        "mass_guard": {"min_managed_proxies": 2, "min_affected_proxies": 2},
    }
    if max_response_bytes is not None:
        cfg["mihomo"]["max_response_bytes"] = max_response_bytes
    return cfg


def write_json(tmpdir, name, data):
    path = os.path.join(tmpdir, name)
    parent = os.path.dirname(path)
    if parent and not os.path.isdir(parent):
        os.makedirs(parent, 0o700)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False)
    return path


def write_text(tmpdir, name, text):
    path = os.path.join(tmpdir, name)
    parent = os.path.dirname(path)
    if parent and not os.path.isdir(parent):
        os.makedirs(parent, 0o700)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    return path


def write_secret(tmpdir, content=SYNTH_SECRET, mode=0o600, name="secret"):
    path = os.path.join(tmpdir, name)
    fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, mode)
    try:
        os.write(fd, content.encode("utf-8"))
    finally:
        os.close(fd)
    os.chmod(path, mode)
    return path


def make_fixture(proxies_map, version="v1.19.36"):
    return {
        "schema_version": 1,
        "global": {"network_error": False},
        "version": {"status": 200, "json": {"meta": True, "version": version}},
        "proxies": {"status": 200, "json": {"proxies": proxies_map}},
    }


class SyntheticMihomoServer:
    """Loopback synthetic Mihomo HTTP server for tests; never contacts real systems."""

    def __init__(self, version="v1.19.36", proxies=None, auth_secret=None):
        self.version = version
        self.proxies = proxies if proxies is not None else {}
        self.auth_secret = auth_secret
        self.requests = []
        self.delay_s = 0.0
        self.redirect_to = None
        self.malformed_body = None
        self.oversized_body = None
        self.status_override = {}
        self.version_status = 200
        self.proxies_status = 200
        self._lock = threading.Lock()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def _record(self):
                length = int(self.headers.get("Content-Length") or 0)
                if length:
                    self.rfile.read(length)
                auth = self.headers.get("Authorization")
                with outer._lock:
                    outer.requests.append({
                        "method": self.command,
                        "path": self.path,
                        "auth_present": auth is not None,
                        "auth_ok": (outer.auth_secret is not None and auth == "Bearer " + outer.auth_secret),
                    })

            def do_GET(self):
                outer._handle(self)

            def do_PUT(self):
                self._record()
                outer._send_json(self, 405, {"message": "method not allowed"})

            def do_POST(self):
                self._record()
                outer._send_json(self, 405, {"message": "method not allowed"})

            def do_PATCH(self):
                self._record()
                outer._send_json(self, 405, {"message": "method not allowed"})

            def do_DELETE(self):
                self._record()
                outer._send_json(self, 405, {"message": "method not allowed"})

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._httpd.daemon_threads = True
        if hasattr(self._httpd, "block_on_close"):
            self._httpd.block_on_close = False
        self._thread = threading.Thread(target=self._httpd.serve_forever, kwargs={"poll_interval": 0.01})
        self._thread.daemon = True
        self._thread.start()

    @property
    def port(self):
        return self._httpd.server_address[1]

    @property
    def base_url(self):
        return "http://127.0.0.1:%d" % self.port

    def _send_json(self, handler, status, payload):
        body = json.dumps(payload).encode("utf-8")
        handler.send_response(status)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("Content-Length", str(len(body)))
        handler.send_header("Connection", "close")
        handler.end_headers()
        try:
            handler.wfile.write(body)
        except OSError:
            pass

    def _handle(self, handler):
        recorder = handler
        length = int(handler.headers.get("Content-Length") or 0)
        if length:
            handler.rfile.read(length)
        auth = handler.headers.get("Authorization")
        with self._lock:
            self.requests.append({
                "method": handler.command,
                "path": handler.path,
                "auth_present": auth is not None,
                "auth_ok": (self.auth_secret is not None and auth == "Bearer " + self.auth_secret),
            })
        if self.delay_s:
            time.sleep(self.delay_s)
        if self.auth_secret is not None and auth != "Bearer " + self.auth_secret:
            self._send_json(handler, 401, {"message": "Unauthorized"})
            return
        if self.redirect_to is not None:
            handler.send_response(302)
            handler.send_header("Location", self.redirect_to)
            handler.send_header("Content-Length", "0")
            handler.send_header("Connection", "close")
            handler.end_headers()
            return
        if handler.path == "/version":
            status = self.status_override.get("/version", self.version_status)
            if status != 200:
                self._send_json(handler, status, {"message": "error"})
                return
            if self.malformed_body is not None:
                self._send_raw(handler, 200, self.malformed_body)
                return
            if self.oversized_body is not None:
                self._send_raw(handler, 200, self.oversized_body)
                return
            self._send_json(handler, 200, {"meta": True, "version": self.version})
            return
        if handler.path == "/proxies":
            status = self.status_override.get("/proxies", self.proxies_status)
            if status != 200:
                self._send_json(handler, status, {"message": "error"})
                return
            if self.malformed_body is not None:
                self._send_raw(handler, 200, self.malformed_body)
                return
            if self.oversized_body is not None:
                self._send_raw(handler, 200, self.oversized_body)
                return
            self._send_json(handler, 200, {"proxies": self.proxies})
            return
        if handler.path.startswith("/proxies/"):
            name = handler.path[len("/proxies/"):]
            if name in self.proxies:
                self._send_json(handler, 200, self.proxies[name])
            else:
                self._send_json(handler, 404, {"message": "proxy not found"})
            return
        self._send_json(handler, 404, {"message": "not found"})

    def _send_raw(self, handler, status, text):
        body = text.encode("utf-8") if isinstance(text, str) else text
        handler.send_response(status)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("Content-Length", str(len(body)))
        handler.send_header("Connection", "close")
        handler.end_headers()
        try:
            handler.wfile.write(body)
        except OSError:
            pass

    def close(self):
        try:
            self._httpd.shutdown()
        except Exception:
            pass
        try:
            self._httpd.server_close()
        except Exception:
            pass
