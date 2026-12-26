"""Passive inventory: allowlist resolution against mock Mihomo API data."""
import ipaddress
from typing import Any, Dict, List, Optional

from .mihomo_mock import MockMihomo


def _normalize_version(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    text = value.strip()
    if text[:1] in ("v", "V"):
        text = text[1:]
    return text


def canonical_server_port(server: str, port: int) -> Optional[str]:
    if not isinstance(server, str) or not server.strip():
        return None
    if type(port) is not int or port < 1 or port > 65535:
        return None
    text = server.strip()
    if any(ch.isspace() for ch in text):
        return None
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return "%s:%d" % (text.lower(), port)
    if addr.version == 6:
        return "[%s]:%d" % (addr.compressed, port)
    return "%s:%d" % (addr.compressed, port)


def build_inventory(config: Any, mock: MockMihomo) -> Dict[str, Any]:
    api_errors: List[Dict[str, str]] = []
    records: List[Dict[str, Any]] = []
    out: Dict[str, Any] = {
        "version": None,
        "api_errors": api_errors,
        "records": records,
        "global_error": None,
    }
    version_res = mock.get_version()
    if not version_res.ok:
        code = version_res.code or "API_VERSION_UNKNOWN"
        api_errors.append({"code": code, "message": version_res.detail or code})
        out["global_error"] = code
        return out
    out["version"] = version_res.version
    if _normalize_version(version_res.version) != _normalize_version(config.mihomo.expected_version):
        code = "API_VERSION_INCOMPATIBLE"
        api_errors.append({"code": code, "message": "Mihomo API version does not match expected version"})
        out["global_error"] = code
        return out

    inv_res = mock.get_proxies()
    if not inv_res.ok:
        code = inv_res.code or "API_MALFORMED"
        api_errors.append({"code": code, "message": inv_res.detail or code})
        out["global_error"] = code
        return out
    proxies_map = inv_res.proxies

    for entry in config.allowlist:
        rec: Dict[str, Any] = {
            "entry": entry,
            "snapshot": None,
            "endpoint": None,
            "actual_transport": None,
            "actual_path_kind": None,
            "alive": None,
            "has_dialer_proxy": False,
            "has_amneziawg_options": False,
            "eligible": False,
            "reasons": [],
            "error": None,
        }
        records.append(rec)
        if entry.name not in proxies_map:
            rec["reasons"].append("PROXY_NOT_FOUND")
            rec["error"] = "PROXY_NOT_FOUND"
            continue
        proxy_res = mock.get_proxy(entry.name)
        if not proxy_res.ok:
            code = proxy_res.code or "API_MALFORMED"
            rec["reasons"].append(code)
            rec["error"] = code
            if code != "PROXY_NOT_FOUND":
                api_errors.append({"code": code, "message": proxy_res.detail or code})
            continue
        snapshot = proxy_res.snapshot
        if type(snapshot) is not dict:
            code = "API_MALFORMED"
            rec["reasons"].append(code)
            rec["error"] = code
            api_errors.append({"code": code, "message": "proxy snapshot is not an object"})
            continue
        proxy_type = snapshot.get("type")
        if not isinstance(proxy_type, str) or not proxy_type.strip():
            code = "API_MALFORMED"
            rec["reasons"].append(code)
            rec["error"] = code
            api_errors.append({"code": code, "message": "proxy snapshot missing type"})
            continue
        snap_name = snapshot.get("name")
        if not isinstance(snap_name, str) or not snap_name.strip() or snap_name != entry.name:
            code = "API_MALFORMED"
            rec["reasons"].append(code)
            rec["error"] = code
            api_errors.append({"code": code, "message": "proxy snapshot name does not match allowlist"})
            continue
        dialer = snapshot.get("dialer-proxy", "")
        if dialer is None:
            dialer = ""
        if not isinstance(dialer, str):
            code = "API_MALFORMED"
            rec["reasons"].append(code)
            rec["error"] = code
            api_errors.append({"code": code, "message": "proxy dialer-proxy is invalid"})
            continue
        alive = snapshot.get("alive")
        if type(alive) is not bool:
            alive = None
        rec["snapshot"] = snapshot
        rec["alive"] = alive
        rec["has_dialer_proxy"] = bool(dialer.strip())
        awg_options = snapshot.get("amnezia-wg-option")
        rec["has_amneziawg_options"] = awg_options is not None and awg_options not in ({}, "", [])
        server = snapshot.get("server")
        port = snapshot.get("port")
        if server is None or server == "" or port is None:
            rec["reasons"].append("ENDPOINT_MISSING")
        elif not isinstance(server, str) or not server.strip() or type(port) is not int or port < 1 or port > 65535:
            rec["reasons"].append("ENDPOINT_INVALID")
        else:
            endpoint_text = canonical_server_port(server, port)
            if endpoint_text is None:
                rec["reasons"].append("ENDPOINT_INVALID")
            else:
                rec["endpoint"] = {"server": server, "port": port, "canonical": endpoint_text}
        t_lower = proxy_type.strip().lower()
        if t_lower in ("wireguard", "wg"):
            actual_transport = "wireguard"
        elif t_lower == "masque":
            actual_transport = "masque"
        else:
            actual_transport = "other"
        if rec["has_dialer_proxy"]:
            actual_path = "nested"
        elif actual_transport == "masque":
            actual_path = "masque"
        elif actual_transport == "wireguard":
            actual_path = "direct"
        else:
            actual_path = "other"
        rec["actual_transport"] = actual_transport
        rec["actual_path_kind"] = actual_path

        if rec["reasons"]:
            # Endpoint missing/invalid takes precedence for this record.
            continue
        if entry.transport == "wireguard":
            if entry.path_kind == "direct":
                if actual_transport != "wireguard" or rec["has_dialer_proxy"] or actual_path != "direct":
                    rec["reasons"].append("PATH_KIND_MISMATCH")
                elif rec["has_amneziawg_options"]:
                    # Amendment #2: regular WireGuard probes are not proof of
                    # AmneziaWG capability; keep it observation-only in MVP-1.
                    rec["reasons"].append("DIRECT_AWG_REQUIRES_QUALIFICATION")
                else:
                    rec["eligible"] = True
            elif entry.path_kind == "nested":
                if actual_transport != "wireguard" or not rec["has_dialer_proxy"]:
                    rec["reasons"].append("PATH_KIND_MISMATCH")
                else:
                    rec["reasons"].append("NESTED_PATH_OBSERVATION_ONLY")
            else:
                rec["reasons"].append("PATH_KIND_MISMATCH")
        elif entry.transport == "masque":
            if entry.path_kind != "masque" or actual_transport != "masque":
                rec["reasons"].append("PATH_KIND_MISMATCH")
            else:
                rec["reasons"].append("MASQUE_OBSERVATION_ONLY")
        else:
            rec["reasons"].append("TRANSPORT_UNSUPPORTED")
    return out
