"""Mock Mihomo API fixture transport for WEM MVP-1 (no network, no sockets)."""
import os
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .config import strict_json_loads
from .models import ConfigError, FixtureError
from .redact import safe_label

_ALLOWED_TOP = {"schema_version", "global", "version", "proxies", "proxy", "delay"}
_ALLOWED_RESPONSE = {"status", "json", "body", "malformed", "timeout", "transport_error"}


@dataclass
class VersionResult:
    ok: bool
    version: Optional[str] = None
    code: Optional[str] = None
    detail: str = ""


@dataclass
class InventoryResult:
    ok: bool
    proxies: Dict[str, Any] = field(default_factory=dict)
    code: Optional[str] = None
    detail: str = ""


@dataclass
class ProxyResult:
    ok: bool
    snapshot: Optional[Dict[str, Any]] = None
    code: Optional[str] = None
    detail: str = ""
    http_status: Optional[int] = None


@dataclass
class DelayResult:
    kind: str  # DELAY_OK | PROBE_FAILED | PROBE_TIMEOUT | API_ERROR
    api_code: Optional[str] = None
    delay_ms: Optional[int] = None
    http_status: Optional[int] = None
    detail: str = ""


def _response_like(value: Any) -> bool:
    return type(value) is dict and bool(set(value.keys()) & _ALLOWED_RESPONSE)


class MockMihomo:
    """Reads only a synthetic fixture file; never opens sockets or files other than the fixture."""

    def __init__(self, fixture_path: str) -> None:
        self._calls: List[Tuple[Any, ...]] = []
        self._delay_index: Dict[Tuple[str, str], int] = {}
        self._proxies_cache: Optional[Dict[str, Any]] = None
        try:
            with open(fixture_path, "rb") as fh:
                raw = fh.read()
        except OSError as exc:
            raise FixtureError("FIXTURE_READ_ERROR", "cannot read fixture " + safe_label(fixture_path)) from exc
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise FixtureError("FIXTURE_ENCODING_ERROR", "fixture is not valid UTF-8") from exc
        try:
            data = strict_json_loads(text, "FIXTURE")
        except ConfigError as exc:
            raise FixtureError("FIXTURE_INVALID_JSON", exc.message) from exc
        self._data = self._validate_fixture(data)

    def _validate_fixture(self, data: Any) -> Dict[str, Any]:
        if type(data) is not dict:
            raise FixtureError("FIXTURE_INVALID", "fixture must be an object")
        keys = set(data.keys())
        if "schema_version" not in data or "version" not in data or "proxies" not in data:
            raise FixtureError("FIXTURE_INVALID", "fixture requires schema_version, version, proxies")
        unknown = sorted(keys - _ALLOWED_TOP)
        if unknown:
            raise FixtureError("FIXTURE_INVALID", "fixture unknown field(s): " + ", ".join(unknown))
        if type(data["schema_version"]) is not int or data["schema_version"] != 1:
            raise FixtureError("FIXTURE_INVALID", "fixture schema_version must be 1")
        for key in ("version", "proxies"):
            if not _response_like(data[key]):
                raise FixtureError("FIXTURE_INVALID", key + " must be a response envelope")
        proxy = data.get("proxy", {})
        delay = data.get("delay", {})
        global_cfg = data.get("global", {})
        if type(proxy) is not dict:
            raise FixtureError("FIXTURE_INVALID", "proxy must be an object")
        for name, envelope in proxy.items():
            if not isinstance(name, str) or not _response_like(envelope):
                raise FixtureError("FIXTURE_INVALID", "proxy entries must be response envelopes")
        if type(delay) is not dict:
            raise FixtureError("FIXTURE_INVALID", "delay must be an object")
        for name, url_map in delay.items():
            if type(name) is not str or type(url_map) is not dict:
                raise FixtureError("FIXTURE_INVALID", "delay must map proxy name to URL map")
            for url, entries in url_map.items():
                if type(url) is not str:
                    raise FixtureError("FIXTURE_INVALID", "delay URL keys must be strings")
                if type(entries) is list:
                    if not entries or any(not _response_like(e) for e in entries):
                        raise FixtureError("FIXTURE_INVALID", "delay lists must contain response envelopes")
                elif not _response_like(entries):
                    raise FixtureError("FIXTURE_INVALID", "delay entries must be response envelopes or lists")
        if type(global_cfg) is not dict or set(global_cfg.keys()) - {"network_error"}:
            raise FixtureError("FIXTURE_INVALID", "global must contain only optional network_error")
        if "network_error" in global_cfg and type(global_cfg["network_error"]) is not bool:
            raise FixtureError("FIXTURE_INVALID", "global.network_error must be boolean")
        out = dict(data)
        out["proxy"] = proxy
        out["delay"] = delay
        out["global"] = global_cfg
        return out

    @property
    def calls(self) -> List[Tuple[Any, ...]]:
        return list(self._calls)

    @property
    def global_network_error(self) -> bool:
        return bool(self._data.get("global", {}).get("network_error", False))

    @staticmethod
    def _unpack(resp: Any) -> Tuple[str, Any, str]:
        if type(resp) is not dict:
            return ("malformed", None, "response is not an object")
        unknown = sorted(set(resp.keys()) - _ALLOWED_RESPONSE)
        if unknown:
            return ("malformed", None, "unknown response field(s)")
        if resp.get("timeout") is True:
            return ("timeout", None, "request timed out")
        if "transport_error" in resp:
            value = resp["transport_error"]
            return ("transport_error", None, value if isinstance(value, str) else "transport error")
        if resp.get("malformed") is True:
            return ("malformed", None, "malformed response")
        status = resp.get("status")
        if type(status) is not int or status < 100 or status > 599:
            return ("malformed", None, "response status is invalid")
        data: Any = None
        if "json" in resp:
            data = resp["json"]
        elif "body" in resp:
            body = resp["body"]
            if not isinstance(body, str):
                return ("malformed", None, "response body is not a string")
            try:
                data = strict_json_loads(body, "FIXTURE")
            except ConfigError:
                return ("malformed", None, "response body is not valid JSON")
        return ("ok", status, data)

    @staticmethod
    def _status_code(status: int, context: str) -> Optional[str]:
        if status == 401:
            return "API_AUTH_ERROR"
        if status == 403:
            return "API_FORBIDDEN"
        if status == 429:
            return "API_RATE_LIMITED"
        if status == 500:
            return "API_INTERNAL_ERROR"
        if status == 404:
            if context in ("proxy", "delay"):
                return "PROXY_NOT_FOUND"
            return "API_NOT_FOUND"
        if status == 503:
            if context in ("version", "proxies", "proxy"):
                return "API_UNAVAILABLE"
            return None
        if status == 504:
            if context in ("version", "proxies", "proxy"):
                return "API_TIMEOUT"
            return None
        return "API_UNEXPECTED_STATUS"

    def get_version(self) -> VersionResult:
        self._calls.append(("version",))
        kind, status, data = self._unpack(self._data["version"])
        if kind == "timeout":
            return VersionResult(False, code="API_TIMEOUT", detail="version request timed out")
        if kind == "transport_error":
            return VersionResult(False, code="API_TRANSPORT_ERROR", detail="version transport error")
        if kind == "malformed":
            return VersionResult(False, code="API_MALFORMED", detail="version response malformed")
        if status != 200:
            code = self._status_code(status, "version") or "API_UNEXPECTED_STATUS"
            return VersionResult(False, code=code, detail="version HTTP status %d" % status)
        if type(data) is not dict or data.get("meta") is not True:
            return VersionResult(False, code="API_VERSION_UNKNOWN", detail="version response missing meta")
        version = data.get("version")
        if not isinstance(version, str) or not version.strip():
            return VersionResult(False, code="API_VERSION_UNKNOWN", detail="version response missing version")
        return VersionResult(True, version=version)

    def get_proxies(self) -> InventoryResult:
        self._calls.append(("proxies",))
        kind, status, data = self._unpack(self._data["proxies"])
        if kind == "timeout":
            return InventoryResult(False, code="API_TIMEOUT", detail="proxies request timed out")
        if kind == "transport_error":
            return InventoryResult(False, code="API_TRANSPORT_ERROR", detail="proxies transport error")
        if kind == "malformed":
            return InventoryResult(False, code="API_MALFORMED", detail="proxies response malformed")
        if status != 200:
            code = self._status_code(status, "proxies") or "API_UNEXPECTED_STATUS"
            return InventoryResult(False, code=code, detail="proxies HTTP status %d" % status)
        if type(data) is not dict or type(data.get("proxies")) is not dict:
            return InventoryResult(False, code="API_MALFORMED", detail="proxies response missing proxies map")
        self._proxies_cache = dict(data["proxies"])
        return InventoryResult(True, proxies=dict(data["proxies"]))

    def get_proxy(self, name: str) -> ProxyResult:
        self._calls.append(("proxy", name))
        explicit = self._data.get("proxy", {})
        if name in explicit:
            kind, status, data = self._unpack(explicit[name])
            if kind == "timeout":
                return ProxyResult(False, code="API_TIMEOUT", detail="proxy request timed out")
            if kind == "transport_error":
                return ProxyResult(False, code="API_TRANSPORT_ERROR", detail="proxy transport error")
            if kind == "malformed":
                return ProxyResult(False, code="API_MALFORMED", detail="proxy response malformed", http_status=status)
            if status != 200:
                code = self._status_code(status, "proxy") or "API_UNEXPECTED_STATUS"
                return ProxyResult(False, code=code, detail="proxy HTTP status %d" % status, http_status=status)
            if type(data) is not dict:
                return ProxyResult(False, code="API_MALFORMED", detail="proxy snapshot is not an object", http_status=200)
            return ProxyResult(True, snapshot=data, http_status=200)
        if self._proxies_cache is None:
            inv = self.get_proxies()
            if not inv.ok:
                return ProxyResult(False, code=inv.code, detail=inv.detail)
        if name in self._proxies_cache:
            snap = self._proxies_cache[name]
            if type(snap) is not dict:
                return ProxyResult(False, code="API_MALFORMED", detail="proxy snapshot is not an object", http_status=200)
            return ProxyResult(True, snapshot=snap, http_status=200)
        return ProxyResult(False, code="PROXY_NOT_FOUND", detail="proxy not found", http_status=404)

    def delay(self, name: str, url: str, timeout_ms: int, expected: str) -> DelayResult:
        self._calls.append(("delay", name, url, timeout_ms, expected))
        entries = self._data.get("delay", {}).get(name, {}).get(url)
        if entries is None:
            return DelayResult("API_ERROR", api_code="API_INTERNAL_ERROR", detail="mock delay fixture missing")
        if type(entries) is list:
            key = (name, url)
            idx = self._delay_index.get(key, 0)
            resp = entries[min(idx, len(entries) - 1)]
            self._delay_index[key] = idx + 1
        else:
            resp = entries
        kind, status, data = self._unpack(resp)
        if kind == "timeout":
            return DelayResult("API_ERROR", api_code="API_TIMEOUT", detail="delay request timed out")
        if kind == "transport_error":
            return DelayResult("API_ERROR", api_code="API_TRANSPORT_ERROR", detail="delay transport error")
        if kind == "malformed":
            return DelayResult("API_ERROR", api_code="API_MALFORMED", detail="delay response malformed")
        if status == 503:
            return DelayResult("PROBE_FAILED", http_status=503, detail="delay test failed")
        if status == 504:
            return DelayResult("PROBE_TIMEOUT", http_status=504, detail="delay test timed out")
        if status != 200:
            code = self._status_code(status, "delay") or "API_UNEXPECTED_STATUS"
            return DelayResult("API_ERROR", api_code=code, detail="delay HTTP status %d" % status, http_status=status)
        if type(data) is not dict:
            return DelayResult("API_ERROR", api_code="API_MALFORMED", detail="delay response is not an object", http_status=200)
        delay = data.get("delay")
        if type(delay) is not int or delay < 1 or delay > 65535:
            return DelayResult("API_ERROR", api_code="API_MALFORMED", detail="delay value is invalid", http_status=200)
        return DelayResult("DELAY_OK", delay_ms=delay, http_status=200)
