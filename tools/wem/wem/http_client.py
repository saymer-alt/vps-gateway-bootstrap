"""Minimal passive Mihomo HTTP client (Python stdlib http.client, loopback only).

Allowed operations are strictly:
  GET /version
  GET /proxies
  GET /proxies/{name}   (optional targeted fallback, never a per-proxy routine loop)

No redirects are followed, no environment HTTP proxy is used, timeouts and response
sizes are bounded, and JSON parsing is strict. Active delay/group endpoints and all
mutating methods are structurally impossible in this module.
"""
import http.client
import json
import time
from urllib.parse import quote, urlencode, urlparse

from .config import LOOPBACK_HOSTS, strict_json_loads
from .models import ApiError, ConfigError, TOOL_VERSION

_ALLOWED_EXACT_PATHS = ("/version", "/proxies")


class PassiveClient:
    def __init__(self, api_base, timeout_ms, max_response_bytes, secret=None):
        parsed = urlparse(api_base)
        if parsed.scheme != "http" or (parsed.hostname or "").lower() not in LOOPBACK_HOSTS:
            raise ConfigError("CONFIG_API_DESTINATION_NOT_ALLOWED", "API destination must be loopback http")
        if parsed.username is not None or parsed.password is not None:
            raise ConfigError("CONFIG_URL_CREDENTIALS", "API destination must not contain credentials")
        if parsed.query or parsed.fragment or parsed.params or parsed.path not in ("", "/"):
            raise ConfigError("CONFIG_API_DESTINATION_NOT_ALLOWED", "API destination must not contain path/query")
        try:
            port = parsed.port
        except ValueError:
            raise ConfigError("CONFIG_INVALID_URL", "API destination has an invalid port") from None
        if port is None or port < 1 or port > 65535:
            raise ConfigError("CONFIG_INVALID_URL", "API destination must include an explicit valid port")
        if type(timeout_ms) is not int or timeout_ms < 100 or timeout_ms > 10000:
            raise ConfigError("CONFIG_VALUE", "api_timeout_ms must be 100..10000")
        if type(max_response_bytes) is not int or max_response_bytes < 65536 or max_response_bytes > 8388608:
            raise ConfigError("CONFIG_VALUE", "max_response_bytes is out of range")
        self._host = parsed.hostname
        self._port = port
        self._timeout_s = timeout_ms / 1000.0
        self._max_bytes = max_response_bytes
        self._secret = secret
        self._calls = []

    @property
    def calls(self):
        return list(self._calls)

    @staticmethod
    def _allowed_path(path):
        if path in _ALLOWED_EXACT_PATHS:
            return True
        if path.startswith("/proxies/") and len(path) > len("/proxies/"):
            rest = path[len("/proxies/"):]
            return bool(rest) and "/" not in rest and "?" not in rest and "#" not in rest
        return False

    def _connect_timeout(self):
        return min(1.0, self._timeout_s)

    def _request(self, path, endpoint, proxy_not_found=False):
        if not self._allowed_path(path):
            raise ApiError("API_FORBIDDEN_PATH", "request path is not allowed")
        deadline = time.monotonic() + self._timeout_s
        conn = None
        resp = None
        try:
            conn = http.client.HTTPConnection(self._host, self._port, timeout=self._connect_timeout())
            conn.connect()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ApiError("API_TIMEOUT", "request timed out")
            if conn.sock is not None:
                conn.sock.settimeout(remaining)
            headers = {
                "Accept": "application/json",
                "Connection": "close",
                "User-Agent": "wem/" + TOOL_VERSION,
            }
            if self._secret is not None:
                headers["Authorization"] = "Bearer " + self._secret
            self._calls.append(("GET", path))
            conn.request("GET", path, headers=headers)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ApiError("API_TIMEOUT", "request timed out")
            if conn.sock is not None:
                conn.sock.settimeout(remaining)
            resp = conn.getresponse()
            status = resp.status
            if 300 <= status <= 399:
                raise ApiError("API_REDIRECT_REJECTED", "redirect response rejected", status)
            if status == 404:
                if proxy_not_found:
                    raise ApiError("PROXY_NOT_FOUND", "proxy not found", status)
                raise ApiError("API_NOT_FOUND", "API endpoint not found", status)
            if status != 200:
                code_map = {
                    401: "API_AUTH_ERROR",
                    403: "API_FORBIDDEN",
                    429: "API_RATE_LIMITED",
                    500: "API_INTERNAL_ERROR",
                    503: "API_UNAVAILABLE",
                    504: "API_TIMEOUT",
                }
                raise ApiError(code_map.get(status, "API_UNEXPECTED_STATUS"),
                               "Mihomo API HTTP status %d" % status, status)
            chunks = []
            total = 0
            while total <= self._max_bytes:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise ApiError("API_TIMEOUT", "request timed out")
                if conn.sock is not None:
                    conn.sock.settimeout(remaining)
                to_read = min(65536, self._max_bytes + 1 - total)
                if to_read <= 0:
                    break
                chunk = resp.read(to_read)
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
                if total > self._max_bytes:
                    raise ApiError("API_RESPONSE_TOO_LARGE", "response exceeds configured limit", status)
            body = b"".join(chunks)
            try:
                text = body.decode("utf-8")
            except UnicodeDecodeError:
                raise ApiError("API_MALFORMED", "response is not valid UTF-8", status) from None
            try:
                data = strict_json_loads(text, "API")
            except ConfigError:
                raise ApiError("API_MALFORMED", "response is not valid JSON", status) from None
            return data
        except ApiError:
            raise
        except (TimeoutError, OSError, http.client.HTTPException) as exc:
            message = str(exc).lower()
            if isinstance(exc, TimeoutError) or "timed out" in message or "timeout" in message:
                raise ApiError("API_TIMEOUT", "request timed out") from None
            if "refused" in message:
                raise ApiError("API_TRANSPORT_ERROR", "connection refused") from None
            raise ApiError("API_TRANSPORT_ERROR", "transport error") from None
        finally:
            if resp is not None:
                try:
                    resp.close()
                except Exception:
                    pass
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    def get_version(self):
        data = self._request("/version", "version")
        if type(data) is not dict or data.get("meta") is not True:
            raise ApiError("API_VERSION_UNKNOWN", "version response missing meta")
        version = data.get("version")
        if not isinstance(version, str) or not version.strip():
            raise ApiError("API_VERSION_UNKNOWN", "version response missing version")
        return version

    def get_proxies(self):
        data = self._request("/proxies", "proxies")
        if type(data) is not dict or type(data.get("proxies")) is not dict:
            raise ApiError("API_MALFORMED", "proxies response missing proxies map")
        return data["proxies"]

    def get_proxy(self, name):
        if not isinstance(name, str) or not name.strip() or any(ord(c) < 32 for c in name):
            raise ApiError("PROXY_NOT_FOUND", "invalid proxy name")
        path = "/proxies/" + quote(name, safe="")
        data = self._request(path, "proxy", proxy_not_found=True)
        if type(data) is not dict:
            raise ApiError("API_MALFORMED", "proxy snapshot is not an object")
        return data


class ActiveMaintenanceClient:
    """Bounded active maintenance adapter for WEM MVP-4 (loopback only).

    Only two mutating/probing operations are structurally allowed:
      PUT /configs                          (reload a configured local file path)
      GET /proxies/{name}/delay?url=&timeout= (functional probe of one proxy)
    The PUT acknowledgement (HTTP 200/204) is NOT proof of application; callers must
    verify config readback and functional delay separately.
    """

    def __init__(self, api_base, timeout_ms, max_response_bytes, secret=None):
        parsed = urlparse(api_base)
        if parsed.scheme != "http" or (parsed.hostname or "").lower() not in LOOPBACK_HOSTS:
            raise ConfigError("CONFIG_API_DESTINATION_NOT_ALLOWED", "API destination must be loopback http")
        if parsed.username is not None or parsed.password is not None:
            raise ConfigError("CONFIG_URL_CREDENTIALS", "API destination must not contain credentials")
        if parsed.query or parsed.fragment or parsed.params or parsed.path not in ("", "/"):
            raise ConfigError("CONFIG_API_DESTINATION_NOT_ALLOWED", "API destination must not contain path/query")
        try:
            port = parsed.port
        except ValueError:
            raise ConfigError("CONFIG_INVALID_URL", "API destination has an invalid port") from None
        if port is None or port < 1 or port > 65535:
            raise ConfigError("CONFIG_INVALID_URL", "API destination must include an explicit valid port")
        if type(timeout_ms) is not int or timeout_ms < 100 or timeout_ms > 10000:
            raise ConfigError("CONFIG_VALUE", "api_timeout_ms must be 100..10000")
        if type(max_response_bytes) is not int or max_response_bytes < 65536 or max_response_bytes > 8388608:
            raise ConfigError("CONFIG_VALUE", "max_response_bytes is out of range")
        self._host = parsed.hostname
        self._port = port
        self._timeout_s = timeout_ms / 1000.0
        self._max_bytes = max_response_bytes
        self._secret = secret
        self._calls = []

    @property
    def calls(self):
        return list(self._calls)

    def _connect_timeout(self):
        return min(1.0, self._timeout_s)

    def _active_path(self, method, path):
        if method == "PUT":
            return path == "/configs"
        if method != "GET":
            return False
        if path in ("/version", "/proxies"):
            return True
        if path.startswith("/proxies/"):
            rest = path[len("/proxies/"):]
            if "/delay?" in rest:
                name_part, query = rest.split("/delay?", 1)
                return bool(name_part) and "/" not in name_part and "#" not in name_part and "url=" in query and "timeout=" in query
            return bool(rest) and "/" not in rest and "?" not in rest and "#" not in rest
        return False

    def _request(self, method, path, route_label, body=None, expect_empty=False):
        if not self._active_path(method, path):
            raise ApiError("API_FORBIDDEN_PATH", "active request path is not allowed")
        deadline = time.monotonic() + self._timeout_s
        conn = None
        resp = None
        try:
            conn = http.client.HTTPConnection(self._host, self._port, timeout=self._connect_timeout())
            conn.connect()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ApiError("API_TIMEOUT", "request timed out")
            if conn.sock is not None:
                conn.sock.settimeout(remaining)
            headers = {
                "Accept": "application/json",
                "Connection": "close",
                "User-Agent": "wem/" + TOOL_VERSION,
            }
            payload = None
            if body is not None:
                payload = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
                headers["Content-Type"] = "application/json"
                headers["Content-Length"] = str(len(payload))
            if self._secret is not None:
                headers["Authorization"] = "Bearer " + self._secret
            self._calls.append((method, route_label))
            conn.request(method, path, body=payload, headers=headers)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ApiError("API_TIMEOUT", "request timed out")
            if conn.sock is not None:
                conn.sock.settimeout(remaining)
            resp = conn.getresponse()
            status = resp.status
            if 300 <= status <= 399:
                raise ApiError("API_REDIRECT_REJECTED", "redirect response rejected", status)
            if method == "PUT":
                if status in (200, 204):
                    self._drain(resp, deadline, conn)
                    return status
                code_map = {401: "API_AUTH_ERROR", 403: "API_FORBIDDEN", 404: "API_NOT_FOUND",
                            429: "API_RATE_LIMITED", 500: "API_INTERNAL_ERROR",
                            503: "API_UNAVAILABLE", 504: "API_TIMEOUT"}
                raise ApiError(code_map.get(status, "API_UNEXPECTED_STATUS"),
                               "Mihomo API HTTP status %d" % status, status)
            if status == 404:
                raise ApiError("PROXY_NOT_FOUND" if route_label == "proxy" else "API_NOT_FOUND",
                               "API endpoint not found", status)
            if status in (503, 504):
                if route_label == "delay":
                    raise ApiError("FUNCTIONAL_PROBE_FAILED" if status == 503 else "API_TIMEOUT",
                                   "functional probe failed", status)
            if status != 200:
                code_map = {401: "API_AUTH_ERROR", 403: "API_FORBIDDEN", 429: "API_RATE_LIMITED",
                            500: "API_INTERNAL_ERROR", 503: "API_UNAVAILABLE", 504: "API_TIMEOUT"}
                raise ApiError(code_map.get(status, "API_UNEXPECTED_STATUS"),
                               "Mihomo API HTTP status %d" % status, status)
            chunks = []
            total = 0
            while total <= self._max_bytes:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise ApiError("API_TIMEOUT", "request timed out")
                if conn.sock is not None:
                    conn.sock.settimeout(remaining)
                to_read = min(65536, self._max_bytes + 1 - total)
                if to_read <= 0:
                    break
                chunk = resp.read(to_read)
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
                if total > self._max_bytes:
                    raise ApiError("API_RESPONSE_TOO_LARGE", "response exceeds configured limit", status)
            raw = b"".join(chunks)
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                raise ApiError("API_MALFORMED", "response is not valid UTF-8", status) from None
            try:
                return strict_json_loads(text, "API")
            except ConfigError:
                raise ApiError("API_MALFORMED", "response is not valid JSON", status) from None
        except ApiError:
            raise
        except (TimeoutError, OSError, http.client.HTTPException) as exc:
            message = str(exc).lower()
            if isinstance(exc, TimeoutError) or "timed out" in message or "timeout" in message:
                raise ApiError("API_TIMEOUT", "request timed out") from None
            if "refused" in message:
                raise ApiError("API_TRANSPORT_ERROR", "connection refused") from None
            raise ApiError("API_TRANSPORT_ERROR", "transport error") from None
        finally:
            if resp is not None:
                try:
                    resp.close()
                except Exception:
                    pass
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    def _drain(self, resp, deadline, conn):
        total = 0
        while total <= self._max_bytes:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return
            if conn.sock is not None:
                conn.sock.settimeout(remaining)
            chunk = resp.read(min(4096, self._max_bytes + 1 - total))
            if not chunk:
                return
            total += len(chunk)

    def get_version(self):
        data = self._request("GET", "/version", "version")
        if type(data) is not dict or data.get("meta") is not True:
            raise ApiError("API_VERSION_UNKNOWN", "version response missing meta")
        version = data.get("version")
        if not isinstance(version, str) or not version.strip():
            raise ApiError("API_VERSION_UNKNOWN", "version response missing version")
        return version

    def get_proxies(self):
        data = self._request("GET", "/proxies", "proxies")
        if type(data) is not dict or type(data.get("proxies")) is not dict:
            raise ApiError("API_MALFORMED", "proxies response missing proxies map")
        return data["proxies"]

    def get_proxy(self, name):
        if not isinstance(name, str) or not name.strip() or any(ord(c) < 32 for c in name):
            raise ApiError("PROXY_NOT_FOUND", "invalid proxy name")
        path = "/proxies/" + quote(name, safe="")
        data = self._request("GET", path, "proxy")
        if type(data) is not dict:
            raise ApiError("API_MALFORMED", "proxy snapshot is not an object")
        return data

    def reload_config(self, config_path):
        if (not isinstance(config_path, str) or not config_path or not config_path.startswith("/")
                or any(ord(ch) < 32 for ch in config_path)):
            raise ApiError("API_INVALID_CONFIG_PATH", "config path is invalid")
        status = self._request("PUT", "/configs", "reload", body={"path": config_path})
        return {"ack_status": status}

    def probe_proxy_delay(self, name, url, timeout_ms):
        if not isinstance(name, str) or not name.strip() or any(ord(c) < 32 for c in name):
            raise ApiError("PROXY_NOT_FOUND", "invalid proxy name")
        if (not isinstance(url, str) or not url or any(ch.isspace() for ch in url)
                or any(ord(ch) < 32 for ch in url)):
            raise ApiError("API_INVALID_PROBE_URL", "probe URL is invalid")
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username is not None or parsed.password is not None:
            raise ApiError("API_INVALID_PROBE_URL", "probe URL is not allowed")
        if type(timeout_ms) is not int or timeout_ms < 100 or timeout_ms > 10000:
            raise ApiError("API_INVALID_PROBE_TIMEOUT", "probe timeout is invalid")
        path = "/proxies/" + quote(name, safe="") + "/delay?" + urlencode(
            [("timeout", str(timeout_ms)), ("url", url)])
        data = self._request("GET", path, "delay")
        if type(data) is not dict:
            raise ApiError("API_MALFORMED", "delay response is not an object")
        delay = data.get("delay")
        if type(delay) is not int or delay < 1 or delay > 65535:
            raise ApiError("FUNCTIONAL_PROBE_FAILED", "proxy delay probe failed")
        return delay
