"""Strict JSON configuration loading/validation for WEM MVP-1."""
import json
import math
import os
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from .models import ConfigError
from .redact import safe_label


class _DuplicateKeyError(Exception):
    pass


class _BadConstantError(Exception):
    pass


def _reject_duplicates(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise _DuplicateKeyError(key)
        out[key] = value
    return out


def _reject_constant(value: str) -> None:
    raise _BadConstantError(value)


def strict_json_loads(text: str, code_prefix: str = "JSON") -> Any:
    """Parse JSON rejecting duplicate keys and NaN/Infinity."""
    try:
        return json.loads(
            text,
            object_pairs_hook=_reject_duplicates,
            parse_constant=_reject_constant,
        )
    except _DuplicateKeyError as exc:
        raise ConfigError(code_prefix + "_DUPLICATE_KEY", "duplicate JSON key") from exc
    except _BadConstantError as exc:
        raise ConfigError(code_prefix + "_INVALID_CONSTANT", "NaN/Infinity are not allowed") from exc
    except (ValueError, TypeError) as exc:
        raise ConfigError(code_prefix + "_INVALID_JSON", "invalid JSON syntax") from exc


def _is_int(value: Any) -> bool:
    return type(value) is int


def _is_number(value: Any) -> bool:
    if type(value) not in (int, float):
        return False
    try:
        return math.isfinite(value)
    except OverflowError:
        return False


def _is_str(value: Any) -> bool:
    return type(value) is str


def _expect_object(value: Any, required: List[str], code: str, name: str, allow_extra: bool = False) -> Dict[str, Any]:
    if type(value) is not dict:
        raise ConfigError(code, name + " must be an object")
    keys = set(value.keys())
    missing = [k for k in required if k not in value]
    if missing:
        raise ConfigError("CONFIG_MISSING_FIELD", name + " missing field(s): " + ", ".join(sorted(missing)))
    if not allow_extra:
        unknown = sorted(keys - set(required))
        if unknown:
            raise ConfigError("CONFIG_UNKNOWN_FIELD", name + " unknown field(s): " + ", ".join(unknown))
    return value


def _expect_int(value: Any, low: int, high: int, code: str, name: str) -> int:
    if not _is_int(value):
        raise ConfigError("CONFIG_TYPE", name + " must be an integer")
    if value < low or value > high:
        raise ConfigError(code, name + " is out of range")
    return value


def _validate_url(value: Any, name: str) -> str:
    if not _is_str(value) or not value:
        raise ConfigError("CONFIG_TYPE", name + " must be a non-empty string")
    if any(ch.isspace() for ch in value):
        raise ConfigError("CONFIG_INVALID_URL", name + " must not contain whitespace")
    parsed = urlparse(value)
    if parsed.scheme not in ("http", "https"):
        raise ConfigError("CONFIG_INVALID_URL", name + " must be an absolute http(s) URL")
    if not parsed.netloc or not parsed.hostname:
        raise ConfigError("CONFIG_INVALID_URL", name + " must include a host")
    if parsed.username is not None or parsed.password is not None:
        raise ConfigError("CONFIG_URL_CREDENTIALS", name + " must not contain credentials")
    try:
        _ = parsed.port
    except ValueError as exc:
        raise ConfigError("CONFIG_INVALID_URL", name + " has an invalid port") from exc
    return value


@dataclass(frozen=True)
class TargetConfig:
    url: str
    expected_status: Tuple[int, ...]


@dataclass(frozen=True)
class HealthPolicy:
    targets: Tuple[TargetConfig, ...]
    repeats: int
    request_timeout_ms: int
    failed_confirmations: int
    degraded_loss_pct: float
    freshness_max_age_s: int


@dataclass(frozen=True)
class MassGuardConfig:
    min_managed_proxies: int
    min_affected_proxies: int


@dataclass(frozen=True)
class AllowlistEntry:
    name: str
    transport: str
    path_kind: str


@dataclass(frozen=True)
class MihomoConfig:
    mode: str
    api_base: str
    secret_ref_type: str
    secret_ref_path: str
    api_timeout_ms: int
    expected_version: str


@dataclass(frozen=True)
class ScoutConfig:
    required_schema_version: int
    expected_version: str
    tun_ping_count: Optional[int]
    freshness_max_age_s: int = 21600


@dataclass(frozen=True)
class Config:
    schema_version: int
    mihomo: MihomoConfig
    scout: ScoutConfig
    allowlist: Tuple[AllowlistEntry, ...]
    health_policy: HealthPolicy
    mass_guard: MassGuardConfig


def validate_config_data(data: Any) -> Config:
    _expect_object(
        data,
        ["schema_version", "mihomo", "scout", "allowlist", "health_policy", "mass_guard"],
        "CONFIG_INVALID",
        "config",
    )
    if not _is_int(data["schema_version"]) or data["schema_version"] != 1:
        raise ConfigError("CONFIG_SCHEMA_VERSION", "schema_version must be 1")

    m = _expect_object(
        data["mihomo"],
        ["mode", "api_base", "secret_ref", "api_timeout_ms", "expected_version"],
        "CONFIG_INVALID",
        "mihomo",
    )
    mode = m["mode"]
    if not _is_str(mode):
        raise ConfigError("CONFIG_TYPE", "mihomo.mode must be a string")
    if mode == "http":
        raise ConfigError("CONFIG_UNSUPPORTED_MODE", "mihomo.mode=http is not supported in MVP-1 (mock only)")
    if mode != "mock":
        raise ConfigError("CONFIG_UNSUPPORTED_MODE", "mihomo.mode must be mock in MVP-1")
    api_base = _validate_url(m["api_base"], "mihomo.api_base")
    secret_ref = _expect_object(m["secret_ref"], ["type", "path"], "CONFIG_SECRET_REF_INVALID", "mihomo.secret_ref")
    if secret_ref["type"] != "file":
        raise ConfigError("CONFIG_SECRET_REF_INVALID", "mihomo.secret_ref.type must be file")
    secret_path = secret_ref["path"]
    if not _is_str(secret_path) or not secret_path or not os.path.isabs(secret_path):
        raise ConfigError("CONFIG_SECRET_REF_INVALID", "mihomo.secret_ref.path must be an absolute file path")
    if any(ch in secret_path for ch in ("\n", "\r", "\x00")):
        raise ConfigError("CONFIG_SECRET_REF_INVALID", "mihomo.secret_ref.path is invalid")
    api_timeout = _expect_int(m["api_timeout_ms"], 100, 60000, "CONFIG_VALUE", "mihomo.api_timeout_ms")
    expected_version = m["expected_version"]
    if not _is_str(expected_version) or not expected_version:
        raise ConfigError("CONFIG_TYPE", "mihomo.expected_version must be a non-empty string")
    mihomo = MihomoConfig(mode, api_base, secret_ref["type"], secret_path, api_timeout, expected_version)

    s = _expect_object(data["scout"], ["required_schema_version", "expected_version", "tun_ping_count"], "CONFIG_INVALID", "scout")
    if not _is_int(s["required_schema_version"]) or s["required_schema_version"] != 1:
        raise ConfigError("CONFIG_SCHEMA_VERSION", "scout.required_schema_version must be 1")
    sver = s["expected_version"]
    if not _is_str(sver) or not sver:
        raise ConfigError("CONFIG_TYPE", "scout.expected_version must be a non-empty string")
    if not re.match(r"^[vV]?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$", sver):
        raise ConfigError("CONFIG_VALUE", "scout.expected_version must be semver-like (e.g. 0.19.0)")
    tpc = s["tun_ping_count"]
    if tpc is not None:
        if not _is_int(tpc) or tpc < 5:
            raise ConfigError("CONFIG_VALUE", "scout.tun_ping_count must be null or an integer >= 5")
    scout = ScoutConfig(s["required_schema_version"], sver, tpc)

    allow_raw = data["allowlist"]
    if type(allow_raw) is not list or not allow_raw:
        raise ConfigError("CONFIG_ALLOWLIST_INVALID", "allowlist must be a non-empty array")
    allow: List[AllowlistEntry] = []
    seen_names = set()
    for idx, item in enumerate(allow_raw):
        obj = _expect_object(item, ["name", "transport", "path_kind"], "CONFIG_ALLOWLIST_INVALID", "allowlist[%d]" % idx)
        name = obj["name"]
        if not _is_str(name) or not name.strip():
            raise ConfigError("CONFIG_ALLOWLIST_INVALID", "allowlist name must be non-empty")
        if name in seen_names:
            raise ConfigError("CONFIG_DUPLICATE_PROXY", "duplicate proxy name in allowlist")
        seen_names.add(name)
        transport = obj["transport"]
        path_kind = obj["path_kind"]
        if transport not in ("wireguard", "masque", "other"):
            raise ConfigError("CONFIG_ALLOWLIST_INVALID", "invalid allowlist transport")
        if path_kind not in ("direct", "nested", "masque"):
            raise ConfigError("CONFIG_ALLOWLIST_INVALID", "invalid allowlist path_kind")
        if transport == "wireguard" and path_kind not in ("direct", "nested"):
            raise ConfigError("CONFIG_ALLOWLIST_INVALID", "wireguard path_kind must be direct or nested")
        if transport == "masque" and path_kind != "masque":
            raise ConfigError("CONFIG_ALLOWLIST_INVALID", "masque path_kind must be masque")
        allow.append(AllowlistEntry(name, transport, path_kind))

    hp = _expect_object(
        data["health_policy"],
        ["targets", "repeats", "request_timeout_ms", "failed_confirmations", "degraded_loss_pct", "freshness_max_age_s"],
        "CONFIG_INVALID",
        "health_policy",
    )
    targets_raw = hp["targets"]
    if type(targets_raw) is not list or not targets_raw:
        raise ConfigError("CONFIG_TARGETS_INVALID", "health_policy.targets must be a non-empty array")
    targets: List[TargetConfig] = []
    seen_urls = set()
    for idx, t in enumerate(targets_raw):
        obj = _expect_object(t, ["url", "expected_status"], "CONFIG_TARGETS_INVALID", "health_policy.targets[%d]" % idx)
        url = _validate_url(obj["url"], "health_policy.targets[%d].url" % idx)
        if url in seen_urls:
            raise ConfigError("CONFIG_TARGETS_INVALID", "duplicate target URL")
        seen_urls.add(url)
        st = obj["expected_status"]
        if type(st) is not list or not st:
            raise ConfigError("CONFIG_TARGETS_INVALID", "expected_status must be a non-empty array")
        statuses: List[int] = []
        for status in st:
            if not _is_int(status) or status < 100 or status > 599:
                raise ConfigError("CONFIG_TARGETS_INVALID", "expected_status entries must be integers 100..599")
            if status in statuses:
                raise ConfigError("CONFIG_TARGETS_INVALID", "duplicate expected_status entry")
            statuses.append(status)
        targets.append(TargetConfig(url, tuple(statuses)))
    repeats = _expect_int(hp["repeats"], 1, 10, "CONFIG_VALUE", "health_policy.repeats")
    req_timeout = _expect_int(hp["request_timeout_ms"], 100, 60000, "CONFIG_VALUE", "health_policy.request_timeout_ms")
    max_fail = repeats * len(targets)
    confirmations = _expect_int(hp["failed_confirmations"], 1, max_fail, "CONFIG_VALUE", "health_policy.failed_confirmations")
    loss = hp["degraded_loss_pct"]
    if not _is_number(loss) or loss <= 0 or loss > 100:
        raise ConfigError("CONFIG_VALUE", "health_policy.degraded_loss_pct must be a number in (0, 100]")
    freshness = _expect_int(hp["freshness_max_age_s"], 1, 10 * 365 * 24 * 3600, "CONFIG_VALUE", "health_policy.freshness_max_age_s")
    health = HealthPolicy(tuple(targets), repeats, req_timeout, confirmations, float(loss), freshness)

    mg = _expect_object(data["mass_guard"], ["min_managed_proxies", "min_affected_proxies"], "CONFIG_INVALID", "mass_guard")
    min_managed = _expect_int(mg["min_managed_proxies"], 1, 1000, "CONFIG_VALUE", "mass_guard.min_managed_proxies")
    min_affected = _expect_int(mg["min_affected_proxies"], 1, 1000, "CONFIG_VALUE", "mass_guard.min_affected_proxies")
    mass_guard = MassGuardConfig(min_managed, min_affected)

    scout = ScoutConfig(scout.required_schema_version, scout.expected_version, scout.tun_ping_count, health.freshness_max_age_s)
    return Config(1, mihomo, scout, tuple(allow), health, mass_guard)


def load_config(path: str) -> Config:
    try:
        with open(path, "rb") as fh:
            raw = fh.read()
    except OSError as exc:
        raise ConfigError("CONFIG_READ_ERROR", "cannot read config " + safe_label(path)) from exc
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ConfigError("CONFIG_ENCODING_ERROR", "config is not valid UTF-8") from exc
    data = strict_json_loads(text, "CONFIG")
    return validate_config_data(data)
