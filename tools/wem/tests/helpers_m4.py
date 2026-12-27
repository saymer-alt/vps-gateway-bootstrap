"""Synthetic helpers for WEM MVP-4 transaction tests (loopback/temp only)."""
import hashlib
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import helpers_m2 as h2
from wem import storage
from wem.scout_runner import candidate_id_for

SEC = 1000000000
BASE = 2000000000000000000
SENTINELS = (
    "SYNTH-PRIVATE-KEY-SENTINEL-WEM-M4",
    "SYNTH-PUBLIC-KEY-SENTINEL-WEM-M4",
    "SYNTH-PRESHARED-SENTINEL-WEM-M4",
    "SYNTH-PRIVATE-KEY-B-SENTINEL-WEM-M4",
    "SYNTH-API-SECRET-SENTINEL-WEM-M4",
)


def make_yaml_text(server="198.51.100.1", port=2408, proxy_name="WG-A"):
    return """mixed-port: 7890
allow-lan: false
mode: rule
log-level: info
dns:
  enable: false
proxies:
  - name: %s
    type: wireguard
    server: %s
    port: %d
    ip: 172.16.0.2
    private-key: SYNTH-PRIVATE-KEY-SENTINEL-WEM-M4
    public-key: SYNTH-PUBLIC-KEY-SENTINEL-WEM-M4
    preshared-key: SYNTH-PRESHARED-SENTINEL-WEM-M4
    mtu: 1280
    udp: true
    persistent-keepalive: 25
    reserved: [0, 0, 0]
  - name: WG-B
    type: wireguard
    server: 198.51.100.2
    port: 2408
    ip: 172.16.0.3
    private-key: SYNTH-PRIVATE-KEY-B-SENTINEL-WEM-M4
    public-key: SYNTH-PUBLIC-KEY-B-SENTINEL-WEM-M4
    mtu: 1280
    udp: true
    persistent-keepalive: 25
proxy-groups:
  - name: SYNTH-EXIT-GROUP
    type: fallback
    proxies:
      - %s
      - WG-B
      - REJECT
rules:
  - DOMAIN-SUFFIX,example.invalid,SYNTH-EXIT-GROUP
  - MATCH,REJECT
listeners:
  - name: mixed-in
    type: mixed
    port: 7891
""" % (proxy_name, server, port, proxy_name)


def write_yaml(tmpdir, name="mihomo.yaml", text=None, mode=0o640):
    if text is None:
        text = make_yaml_text()
    path = os.path.join(tmpdir, name)
    parent = os.path.dirname(path)
    if parent and not os.path.isdir(parent):
        os.makedirs(parent, 0o700)
    flags = os.O_CREAT | os.O_TRUNC | os.O_WRONLY
    fd = os.open(path, flags, mode)
    try:
        os.write(fd, text.encode("utf-8"))
    finally:
        os.close(fd)
    os.chmod(path, mode)
    return path


def file_sha(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def read_text(path):
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read()


def read_bytes(path):
    with open(path, "rb") as fh:
        return fh.read()


def make_scout_script(tmpdir, name="scout.py"):
    path = os.path.join(tmpdir, name)
    text = """#!%s
import json, os, sys
try:
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "scout.calls"), "a") as fh:
        fh.write(" ".join(sys.argv[1:]) + "\\n")
except OSError:
    pass
args = sys.argv[1:]
if not args or args[0] != "scan":
    sys.exit(2)
print(json.dumps({
    "$schema": "https://raw.githubusercontent.com/vernette/warpscout/master/schema/warpscout-v1.schema.json",
    "version": 1, "proto": "wg", "total": 0, "working_count": 0, "best": None,
    "picks": [], "working": [], "torn": []}))
""" % sys.executable
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    os.chmod(path, 0o700)
    return path


def make_auto_config(
    tmpdir,
    server_port,
    yaml_path,
    mode="AUTO_MAINTENANCE",
    instance_id="synthetic-instance",
    allowlist=None,
    maintenance=None,
    api_timeout_ms=2000,
    secret_ref=None,
    config_name="config.json",
    db_name="state/wem.sqlite3",
    lock_name="state/monitor.lock",
    backup_name="backups",
):
    scout = make_scout_script(tmpdir)
    account = os.path.join(tmpdir, "synthetic-warpscout-account.json")
    if not os.path.exists(account):
        with open(account, "w", encoding="utf-8") as fh:
            fh.write("SYNTH-ACCOUNT-SENTINEL-NOT-READ-BY-WEM")
    if allowlist is None:
        allowlist = [{
            "name": h2.WG_A, "transport": "wireguard", "path_kind": "direct",
            "profile": "DIRECT-WG", "generation": "g1",
            "active_endpoint": "198.51.100.1:2408",
        }]
    if maintenance is None:
        maintenance = {}
    m = {
        "enabled": True, "mode": mode, "active_checks_enabled": True,
        "auto_maintenance_enabled": (mode == "AUTO_MAINTENANCE"),
        "scout_executable": scout,
        "sustained_failure_min_duration_s": 1, "sustained_failure_min_windows": 1,
        "active_failure_repeats": 1, "recovery_stable_duration_s": 100,
        "recovery_min_successes": 2, "cooldown_s": 600,
        "common_failure_min_proxies": 2, "common_failure_window_s": 300,
        "scout_timeout_s": 2, "scout_max_stdout_bytes": 1000000,
        "scout_request_timeout_s": 2, "scout_account_file": account,
        "scout_stream_json": False, "candidate_ttl_s": 21600,
    }
    m.update(maintenance)
    cfg = h2.make_config(
        tmpdir, mode="mock", api_base="http://127.0.0.1:%d" % server_port,
        allowlist=allowlist, monitor={"min_samples": 2},
        secret_ref=secret_ref or {"type": "none"},
        instance_id=instance_id, db_name=db_name, lock_name=lock_name,
        config_name=config_name,
    )
    cfg["mihomo"]["api_timeout_ms"] = api_timeout_ms
    cfg["maintenance"] = m
    cfg["transaction"] = {
        "config_path": yaml_path,
        "proxy_name": h2.WG_A,
        "backup_dir": os.path.join(tmpdir, backup_name),
        "functional_repeats": 1,
    }
    return cfg


def write_config(tmpdir, cfg, name="config.json"):
    return h2.write_json(tmpdir, name, cfg)


def _db_path(cfg):
    if hasattr(cfg, "storage"):
        return cfg.storage.db_path
    return cfg["storage"]["db_path"]


def _instance_id(cfg):
    if hasattr(cfg, "instance_id"):
        return cfg.instance_id
    return cfg["instance_id"]


def seed_failed_proxy(
    cfg,
    now_ns,
    proxy_name="WG-A",
    endpoint="198.51.100.10:2408",
    generation="g1",
    gen_source="operator_config",
    health="DEGRADED",
    prev_state="FAILURE_CONFIRMED",
    profile="DIRECT-WG",
    transport="wireguard",
    path_kind="direct",
    candidate=True,
    stale=False,
    with_old_generation=False,
    instance_id=None,
):
    db = _db_path(cfg)
    instance_id = instance_id or _instance_id(cfg)
    conn = storage.open_db(db, readonly=False, create_parent=True)
    try:
        with storage.write_transaction(conn):
            conn.execute("DELETE FROM observations WHERE instance_id=? AND proxy_name=?", (instance_id, proxy_name))
            row = conn.execute(
                "SELECT generation_uid FROM proxy_generations WHERE instance_id=? AND proxy_name=? AND active=1",
                (instance_id, proxy_name)).fetchone()
            if row is None:
                if with_old_generation:
                    old_uid = conn.execute(
                        "INSERT INTO proxy_generations (instance_id, proxy_name, generation_id, generation_source, "
                        "profile, transport, path_kind, started_at_ns, ended_at_ns, active) VALUES (?,?,?,?,?,?,?,?,?,0)",
                        (instance_id, proxy_name, "g0", gen_source, profile, transport, path_kind,
                         now_ns - 5000 * SEC, now_ns - 1000 * SEC)).lastrowid
                    run_old = storage.insert_monitor_run(conn, now_ns - 4000 * SEC, now_ns - 4000 * SEC,
                                                         "OK", "AVAILABLE", "v1.19.36", None, None, 1, 1, "fp")
                    storage.insert_observation(conn, "old-gen-obs-%s" % old_uid, run_old, old_uid,
                                               instance_id, proxy_name, now_ns - 4000 * SEC, 20, 1, "main", None)
                cur = conn.execute(
                    "INSERT INTO proxy_generations (instance_id, proxy_name, generation_id, generation_source, "
                    "profile, transport, path_kind, started_at_ns, active) VALUES (?,?,?,?,?,?,?,?,1)",
                    (instance_id, proxy_name,
                     generation if gen_source == "operator_config" else generation,
                     gen_source, profile, transport, path_kind, now_ns - 5000 * SEC))
                gen_uid = cur.lastrowid
            else:
                gen_uid = row[0]
            run_id = storage.insert_monitor_run(conn, now_ns, now_ns, "OK", "AVAILABLE", "v1.19.36", None, None, 5, 5, "fp")
            for i in range(5):
                t = now_ns - (4 - i) * 10 * SEC
                if stale:
                    t = now_ns - 5000 * SEC - i * SEC
                delay = 0 if health == "DEGRADED" else 25
                key = hashlib.sha256(("seed|%s|%s|%d|%d" % (proxy_name, health, now_ns, i)).encode()).hexdigest()
                storage.insert_observation(conn, key, run_id, gen_uid, instance_id, proxy_name, t,
                                           delay, 1 if delay > 0 else 0, "main", None)
            if prev_state is not None:
                storage.upsert_maintenance_state(
                    conn, instance_id, proxy_name, prev_state, now_ns - 100 * SEC,
                    now_ns - 500 * SEC if prev_state in ("FAILURE_CONFIRMED", "RECOVERING") else None,
                    1, now_ns - 50 * SEC if prev_state == "RECOVERING" else None,
                    1 if prev_state == "RECOVERING" else 0, None, now_ns - 10 * SEC,
                    json.dumps([prev_state], sort_keys=True))
            if candidate and endpoint is not None:
                cid = candidate_id_for(instance_id, profile, transport, path_kind, "wg", endpoint) \
                    if endpoint != "bad" else "synth-candidate-invalid"
                storage.upsert_candidate(conn, {
                    "candidate_id": cid, "instance_id": instance_id, "profile": profile,
                    "transport": transport, "path_kind": path_kind, "proto": "wg", "source": "scout",
                    "first_seen_ns": now_ns - 10 * SEC, "last_seen_ns": now_ns,
                    "fresh_until_ns": now_ns + 3600 * SEC, "last_verified_ns": now_ns,
                    "verification_attempts": 1, "verification_successes": 1,
                    "verification_failures": 0, "qualification": "TUNNEL_VERIFIED",
                    "suitability": "SUITABLE",
                    "reasons_json": json.dumps(["REPEATED_TUNNEL_VERIFICATION_PASSED"], sort_keys=True),
                    "generation_ref": gen_uid, "updated_at_ns": now_ns, "endpoint": endpoint,
                })
    finally:
        storage.close_db(conn)


def read_transactions(cfg):
    conn = storage.open_db(_db_path(cfg), readonly=True)
    try:
        rows = [dict(r) for r in conn.execute(
            "SELECT * FROM maintenance_transactions ORDER BY transaction_id ASC").fetchall()]
        events = [dict(r) for r in conn.execute(
            "SELECT * FROM transaction_journal_events ORDER BY event_id ASC").fetchall()]
        blocks = [dict(r) for r in conn.execute(
            "SELECT * FROM automation_blocks ORDER BY since_ns ASC").fetchall()]
        gens = [dict(r) for r in conn.execute(
            "SELECT * FROM proxy_generations ORDER BY generation_uid ASC").fetchall()]
        obs = [dict(r) for r in conn.execute(
            "SELECT * FROM observations ORDER BY obs_uid ASC").fetchall()]
        return {"transactions": rows, "events": events, "blocks": blocks, "generations": gens, "observations": obs}
    finally:
        storage.close_db(conn)


class ActiveMihomoServer:
    """Synthetic loopback Mihomo maintenance API server (no real network)."""

    def __init__(self, version="v1.19.36", auth_secret=None, initial_sha=None,
                 apply_on_reload=True, reload_status=204, reload_delay_s=0.0,
                 functional_mode="ok", functional_delay_s=0.0, require_reload=True,
                 proxy_name="WG-A"):
        self.version = version
        self.auth_secret = auth_secret
        self.initial_sha = initial_sha
        self.loaded_sha = initial_sha
        self.apply_on_reload = apply_on_reload
        self.reload_status = reload_status
        self.reload_delay_s = reload_delay_s
        self.functional_mode = functional_mode
        self.functional_delay_s = functional_delay_s
        self.require_reload = require_reload
        self.proxy_name = proxy_name
        self.requests = []
        self.reload_bodies = []
        self._lock = threading.Lock()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def _record(self):
                auth = self.headers.get("Authorization")
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                with outer._lock:
                    outer.requests.append({
                        "method": self.command, "path": self.path,
                        "auth_present": auth is not None,
                        "auth_ok": (outer.auth_secret is not None and auth == "Bearer " + outer.auth_secret),
                    })
                return body

            def do_GET(self):
                self._record()
                if outer.auth_secret is not None and self.headers.get("Authorization") != "Bearer " + outer.auth_secret:
                    outer._send_json(self, 401, {"message": "Unauthorized"})
                    return
                if self.path == "/version":
                    outer._send_json(self, 200, {"meta": True, "version": outer.version})
                    return
                if self.path == "/proxies":
                    outer._send_json(self, 200, {"proxies": {outer.proxy_name: {
                        "name": outer.proxy_name, "type": "WireGuard", "alive": True, "history": []}}})
                    return
                if self.path.startswith("/proxies/"):
                    rest = self.path[len("/proxies/"):]
                    if "/delay?" in rest:
                        name = rest.split("/delay?", 1)[0]
                        if outer.functional_delay_s:
                            time.sleep(outer.functional_delay_s)
                        changed = outer.loaded_sha != outer.initial_sha if outer.initial_sha is not None else True
                        ok = outer.functional_mode == "ok" and (changed or not outer.require_reload)
                        if ok:
                            outer._send_json(self, 200, {"delay": 37})
                        else:
                            outer._send_json(self, 503, {"message": "probe failed"})
                        return
                    if rest == outer.proxy_name:
                        outer._send_json(self, 200, {"name": outer.proxy_name, "type": "WireGuard",
                                                     "alive": True, "history": []})
                        return
                outer._send_json(self, 404, {"message": "not found"})

            def do_PUT(self):
                body = self._record()
                if outer.auth_secret is not None and self.headers.get("Authorization") != "Bearer " + outer.auth_secret:
                    outer._send_json(self, 401, {"message": "Unauthorized"})
                    return
                if self.path != "/configs":
                    outer._send_json(self, 404, {"message": "not found"})
                    return
                try:
                    parsed = json.loads(body.decode("utf-8"))
                except Exception:
                    outer._send_json(self, 400, {"message": "bad json"})
                    return
                with outer._lock:
                    outer.reload_bodies.append(parsed)
                if outer.reload_delay_s:
                    time.sleep(outer.reload_delay_s)
                if outer.reload_status not in (200, 204):
                    outer._send_json(self, outer.reload_status, {"message": "reload failed"})
                    return
                if outer.apply_on_reload:
                    path = parsed.get("path")
                    try:
                        with open(path, "rb") as fh:
                            outer.loaded_sha = hashlib.sha256(fh.read()).hexdigest()
                    except OSError:
                        pass
                self.send_response(outer.reload_status)
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()
                try:
                    self.wfile.flush()
                except OSError:
                    pass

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

    def _send_json(self, handler, status, payload):
        body = json.dumps(payload).encode("utf-8")
        try:
            handler.send_response(status)
            handler.send_header("Content-Type", "application/json")
            handler.send_header("Content-Length", str(len(body)))
            handler.send_header("Connection", "close")
            handler.end_headers()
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
