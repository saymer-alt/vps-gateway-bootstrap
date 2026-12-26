"""Synthetic-only test helpers for WEM MVP-1 (no real addresses/accounts)."""
import copy
import io
import json
import os
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone

from wem import cli
from wem.scout_adapter import SCOUT_SCHEMA_URL

WG1 = "WARP-WG-SYNTH-1"
WG1_SERVER = "198.51.100.10"
WG1_PORT = 2408
WG2 = "WARP-WG-SYNTH-2"
WG2_SERVER = "203.0.113.10"
WG2_PORT = 2408
NESTED = "WARP-WG-SYNTH-NESTED"
NESTED_SERVER = "198.51.100.20"
MASQUE = "WARP-MASQUE-SYNTH-1"
MASQUE_SERVER = "198.51.100.30"
TARGET1 = "https://example.invalid/204"
TARGET2 = "https://example.invalid/status"


def base_config(
    allowlist=None,
    targets=None,
    repeats=3,
    degraded_loss_pct=5,
    freshness_max_age_s=21600,
    failed_confirmations=3,
    tun_ping_count=10,
    expected_version="v1.19.36",
    mass_guard=None,
    mode="mock",
):
    if allowlist is None:
        allowlist = [{"name": WG1, "transport": "wireguard", "path_kind": "direct"}]
    if targets is None:
        targets = [
            {"url": TARGET1, "expected_status": [204]},
            {"url": TARGET2, "expected_status": [200, 204]},
        ]
    if mass_guard is None:
        mass_guard = {"min_managed_proxies": 2, "min_affected_proxies": 2}
    return {
        "schema_version": 1,
        "mihomo": {
            "mode": mode,
            "api_base": "http://127.0.0.1:9090",
            "secret_ref": {"type": "file", "path": "/etc/wem/mihomo.secret"},
            "api_timeout_ms": 2000,
            "expected_version": expected_version,
        },
        "scout": {
            "required_schema_version": 1,
            "expected_version": "0.19.0",
            "tun_ping_count": tun_ping_count,
        },
        "allowlist": allowlist,
        "health_policy": {
            "targets": targets,
            "repeats": repeats,
            "request_timeout_ms": 3000,
            "failed_confirmations": failed_confirmations,
            "degraded_loss_pct": degraded_loss_pct,
            "freshness_max_age_s": freshness_max_age_s,
        },
        "mass_guard": mass_guard,
    }


def proxy_snapshot(name, server, port, alive=True, proxy_type="WireGuard", dialer="", **extra):
    snap = {
        "name": name,
        "type": proxy_type,
        "server": server,
        "port": port,
        "alive": alive,
        "dialer-proxy": dialer,
        "history": [{"delay": 42}],
    }
    snap.update(extra)
    return snap


def healthy_fixture(proxy_defs=None, targets=None, repeats=3, alive=True, delay_ms=42):
    if targets is None:
        targets = [TARGET1, TARGET2]
    if proxy_defs is None:
        proxy_defs = [(WG1, WG1_SERVER, WG1_PORT, "WireGuard", "")]
    proxies = {}
    proxy_map = {}
    delay = {}
    for name, server, port, ptype, dialer in proxy_defs:
        snap = proxy_snapshot(name, server, port, alive=alive, proxy_type=ptype, dialer=dialer)
        proxies[name] = snap
        proxy_map[name] = {"status": 200, "json": copy.deepcopy(snap)}
        delay[name] = {
            url: [{"status": 200, "json": {"delay": delay_ms + i}} for i in range(repeats)]
            for url in targets
        }
    return {
        "schema_version": 1,
        "global": {"network_error": False},
        "version": {"status": 200, "json": {"meta": True, "version": "v1.19.36"}},
        "proxies": {"status": 200, "json": {"proxies": proxies}},
        "proxy": proxy_map,
        "delay": delay,
    }


def scout_endpoint(
    ip=WG1_SERVER,
    port=WG1_PORT,
    endpoint=None,
    measured=True,
    loss_pct=0.0,
    tun_ping_ms=20.0,
    ping_ms=5.0,
    torn=False,
    **overrides
):
    if endpoint is None:
        endpoint = "%s:%d" % (ip, port) if ":" not in ip else "[%s]:%d" % (ip, port)
    obj = {
        "endpoint": endpoint,
        "ip": ip,
        "port": port,
        "seen_as": "SE",
        "node": "ARN",
        "node_city": "Stockholm",
        "node_country": "SE",
        "ping_ms": ping_ms,
        "tun_ping_ms": tun_ping_ms if measured else None,
        "loss_pct": loss_pct if measured else None,
        "speed_mbps": None,
        "measured": measured,
        "torn": torn,
    }
    obj.update(overrides)
    return obj


def scout_result(
    working=None,
    torn=None,
    total=None,
    proto="wg",
    best=None,
    picks=None,
    version=1,
    schema=None,
):
    working = list(working or [])
    torn = list(torn or [])
    if total is None:
        total = len(working) + len(torn)
    if best is None:
        best = working[0]["endpoint"] if working else None
    if picks is None:
        picks = [working[0]] if working else []
    return {
        "$schema": schema or SCOUT_SCHEMA_URL,
        "version": version,
        "proto": proto,
        "total": total,
        "working_count": len(working),
        "best": best,
        "picks": picks,
        "working": working,
        "torn": torn,
    }


def write_json(tmpdir, name, data):
    path = os.path.join(tmpdir, name)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False)
    return path


def write_text(tmpdir, name, text):
    path = os.path.join(tmpdir, name)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    return path


def run_cli(argv):
    out = io.StringIO()
    err = io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.run(argv)
    return code, out.getvalue(), err.getvalue()


def parse_json(text):
    return json.loads(text)


def now_iso():
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def old_iso(seconds=100000):
    return (datetime.now(timezone.utc) - timedelta(seconds=seconds)).replace(microsecond=0).isoformat()
