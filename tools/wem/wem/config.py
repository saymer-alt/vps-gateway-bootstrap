"""Strict JSON configuration loading/validation for WEM (schema v1 mock, schema v2 monitor)."""
import ipaddress
import json
import math
import os
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from .models import ConfigError
from .redact import safe_label

WINDOWS = ("15m", "1h", "24h", "7d")
PROFILES = ("DIRECT-WG", "DIRECT-AWG", "DIALER-WG")
SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
LOOPBACK_HOSTS = ("127.0.0.1", "::1", "localhost")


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


def _expect_allowed(value: Any, required: List[str], allowed: List[str], code: str, name: str) -> Dict[str, Any]:
    if type(value) is not dict:
        raise ConfigError(code, name + " must be an object")
    keys = set(value.keys())
    missing = [k for k in required if k not in value]
    if missing:
        raise ConfigError("CONFIG_MISSING_FIELD", name + " missing field(s): " + ", ".join(sorted(missing)))
    unknown = sorted(keys - set(allowed))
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


def _validate_loopback_api_base(value: Any, name: str) -> str:
    if not _is_str(value) or not value:
        raise ConfigError("CONFIG_TYPE", name + " must be a non-empty string")
    if any(ch.isspace() for ch in value):
        raise ConfigError("CONFIG_INVALID_URL", name + " must not contain whitespace")
    parsed = urlparse(value)
    if parsed.scheme != "http":
        raise ConfigError("CONFIG_API_DESTINATION_NOT_ALLOWED", name + " must use http on loopback")
    if parsed.username is not None or parsed.password is not None:
        raise ConfigError("CONFIG_URL_CREDENTIALS", name + " must not contain credentials")
    if parsed.query or parsed.fragment or parsed.params:
        raise ConfigError("CONFIG_API_DESTINATION_NOT_ALLOWED", name + " must not contain query/fragment")
    if parsed.path not in ("", "/"):
        raise ConfigError("CONFIG_API_DESTINATION_NOT_ALLOWED", name + " must not contain a path")
    host = (parsed.hostname or "").lower()
    if host not in LOOPBACK_HOSTS:
        raise ConfigError("CONFIG_API_DESTINATION_NOT_ALLOWED", name + " must point to loopback")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ConfigError("CONFIG_INVALID_URL", name + " has an invalid port") from exc
    if port is None or port < 1 or port > 65535:
        raise ConfigError("CONFIG_INVALID_URL", name + " must include an explicit valid port")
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
    profile: Optional[str] = None
    generation: Optional[str] = None
    active_endpoint: Optional[str] = None


@dataclass(frozen=True)
class MihomoConfig:
    mode: str
    api_base: str
    secret_ref_type: str
    secret_ref_path: str
    api_timeout_ms: int
    expected_version: str
    max_response_bytes: int = 1048576


@dataclass(frozen=True)
class ScoutConfig:
    required_schema_version: int
    expected_version: str
    tun_ping_count: Optional[int]
    freshness_max_age_s: int = 21600


@dataclass(frozen=True)
class MonitorConfig:
    interval_seconds: int = 30
    default_window: str = "24h"
    short_window: str = "1h"
    min_samples: int = 5
    stale_after_s: int = 120
    gap_threshold_s: int = 90
    suspect_success_pct: float = 90.0
    degraded_success_pct: float = 70.0
    retention_days: int = 30
    exit_group: Optional[str] = None


@dataclass(frozen=True)
class StorageConfig:
    db_path: str = ""
    lock_path: str = ""


@dataclass(frozen=True)
class MaintenanceConfig:
    enabled: bool
    mode: str
    active_checks_enabled: bool
    scout_executable: str
    sustained_failure_min_duration_s: int = 900
    sustained_failure_min_windows: int = 3
    active_failure_repeats: int = 3
    recovery_stable_duration_s: int = 900
    recovery_min_successes: int = 5
    cooldown_s: int = 1800
    common_failure_min_proxies: int = 2
    common_failure_window_s: int = 300
    scout_timeout_s: int = 120
    scout_max_stdout_bytes: int = 4194304
    scout_max_stderr_bytes: int = 65536
    scout_max_candidates: int = 20
    scout_retries: int = 0
    scout_request_timeout_s: int = 2
    scout_account_file: Optional[str] = None
    scout_stream_json: bool = False
    candidate_ttl_s: int = 21600
    active_retention_days: int = 30
    candidate_retention_days: int = 30
    generation_history_retention_days: int = 365
    cycle_time_budget_s: int = 480
    auto_maintenance_enabled: bool = False


@dataclass(frozen=True)
class TransactionConfig:
    config_path: str
    proxy_name: str
    backup_dir: str
    owner_uid: Optional[int] = None
    owner_gid: Optional[int] = None
    functional_repeats: int = 2
    broker_socket: Optional[str] = None


@dataclass(frozen=True)
class QualificationConfig:
    targets: Tuple[str, ...]
    ports: Tuple[int, ...] = (2408,)
    max_targets: int = 4
    max_ports: int = 2
    max_subprocesses: int = 16
    max_candidates: int = 4
    max_verification_candidates: int = 2
    max_repeats: int = 2
    request_timeout_s: int = 2
    process_timeout_s: int = 30
    cycle_time_budget_s: int = 90
    proxy_name: Optional[str] = None
    current_endpoint: Optional[str] = None
    mode: str = "QUALIFICATION_ONLY"


@dataclass(frozen=True)
class Config:
    schema_version: int
    mihomo: MihomoConfig
    scout: ScoutConfig
    allowlist: Tuple[AllowlistEntry, ...]
    health_policy: HealthPolicy
    mass_guard: MassGuardConfig
    instance_id: Optional[str] = None
    monitor: Optional[MonitorConfig] = None
    storage: Optional[StorageConfig] = None
    maintenance: Optional[MaintenanceConfig] = None
    transaction: Optional[TransactionConfig] = None
    qualification: Optional[QualificationConfig] = None


def _parse_secret_ref(secret_ref: Any, allow_none: bool) -> Tuple[str, str]:
    if type(secret_ref) is not dict:
        raise ConfigError("CONFIG_SECRET_REF_INVALID", "mihomo.secret_ref must be an object")
    ref_type = secret_ref.get("type")
    if allow_none and ref_type == "none":
        unknown = sorted(set(secret_ref.keys()) - {"type"})
        if unknown:
            raise ConfigError("CONFIG_UNKNOWN_FIELD", "mihomo.secret_ref unknown field(s): " + ", ".join(unknown))
        return ("none", "")
    if ref_type != "file":
        raise ConfigError("CONFIG_SECRET_REF_INVALID", "mihomo.secret_ref.type must be file")
    obj = _expect_object(secret_ref, ["type", "path"], "CONFIG_SECRET_REF_INVALID", "mihomo.secret_ref")
    secret_path = obj["path"]
    if not _is_str(secret_path) or not secret_path or not os.path.isabs(secret_path):
        raise ConfigError("CONFIG_SECRET_REF_INVALID", "mihomo.secret_ref.path must be an absolute file path")
    if any(ch in secret_path for ch in ("\n", "\r", "\x00")):
        raise ConfigError("CONFIG_SECRET_REF_INVALID", "mihomo.secret_ref.path is invalid")
    return ("file", secret_path)


def _parse_common_sections(data: Dict[str, Any], allow_none_secret: bool, allow_passive: bool) -> Tuple[MihomoConfig, ScoutConfig, Tuple[AllowlistEntry, ...], HealthPolicy, MassGuardConfig, Optional[MonitorConfig], Optional[StorageConfig], Optional[str]]:
    # Mihomo section.
    if allow_passive:
        m = _expect_allowed(
            data["mihomo"],
            ["mode", "api_base", "secret_ref", "api_timeout_ms", "expected_version"],
            ["mode", "api_base", "secret_ref", "api_timeout_ms", "expected_version", "max_response_bytes"],
            "CONFIG_INVALID",
            "mihomo",
        )
    else:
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
        raise ConfigError("CONFIG_UNSUPPORTED_MODE", "mihomo.mode=http is not supported (passive or mock only)")
    if allow_passive:
        if mode not in ("mock", "passive"):
            raise ConfigError("CONFIG_UNSUPPORTED_MODE", "mihomo.mode must be mock or passive")
        api_base = _validate_loopback_api_base(m["api_base"], "mihomo.api_base")
        secret_type, secret_path = _parse_secret_ref(m["secret_ref"], allow_none=True)
        max_bytes = 1048576
        if "max_response_bytes" in m:
            max_bytes = _expect_int(m["max_response_bytes"], 65536, 8388608, "CONFIG_VALUE", "mihomo.max_response_bytes")
    else:
        if mode != "mock":
            raise ConfigError("CONFIG_UNSUPPORTED_MODE", "mihomo.mode must be mock in schema v1")
        api_base = _validate_url(m["api_base"], "mihomo.api_base")
        secret_type, secret_path = _parse_secret_ref(m["secret_ref"], allow_none=False)
        max_bytes = 1048576
    api_timeout = _expect_int(m["api_timeout_ms"], 100, 60000, "CONFIG_VALUE", "mihomo.api_timeout_ms")
    if allow_passive and api_timeout > 10000:
        raise ConfigError("CONFIG_VALUE", "mihomo.api_timeout_ms must be 100..10000 in schema v2")
    expected_version = m["expected_version"]
    if not _is_str(expected_version) or not expected_version:
        raise ConfigError("CONFIG_TYPE", "mihomo.expected_version must be a non-empty string")
    mihomo = MihomoConfig(mode, api_base, secret_type, secret_path, api_timeout, expected_version, max_bytes)

    # Scout section.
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

    # Allowlist.
    allow_raw = data["allowlist"]
    if type(allow_raw) is not list or not allow_raw:
        raise ConfigError("CONFIG_ALLOWLIST_INVALID", "allowlist must be a non-empty array")
    allow: List[AllowlistEntry] = []
    seen_names = set()
    for idx, item in enumerate(allow_raw):
        if allow_passive:
            obj = _expect_allowed(
                item,
                ["name", "transport", "path_kind", "profile"],
                ["name", "transport", "path_kind", "profile", "generation", "active_endpoint"],
                "CONFIG_ALLOWLIST_INVALID",
                "allowlist[%d]" % idx,
            )
        else:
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
        profile = None
        generation = None
        if allow_passive:
            profile = obj["profile"]
            if profile not in PROFILES:
                raise ConfigError("CONFIG_ALLOWLIST_INVALID", "invalid profile")
            if profile in ("DIRECT-WG", "DIRECT-AWG"):
                if transport != "wireguard" or path_kind != "direct":
                    raise ConfigError("CONFIG_ALLOWLIST_INVALID", profile + " requires wireguard/direct")
            elif profile == "DIALER-WG":
                if transport != "wireguard" or path_kind != "nested":
                    raise ConfigError("CONFIG_ALLOWLIST_INVALID", "DIALER-WG requires wireguard/nested")
            if "generation" in obj and obj["generation"] is not None:
                generation = obj["generation"]
                if not _is_str(generation) or not SAFE_TOKEN_RE.match(generation):
                    raise ConfigError("CONFIG_ALLOWLIST_INVALID", "generation must match [A-Za-z0-9._-]{1,64}")
        active_endpoint = None
        if allow_passive and obj.get("active_endpoint") is not None:
            ae = obj["active_endpoint"]
            if not _is_str(ae) or any(ch.isspace() for ch in ae):
                raise ConfigError("CONFIG_ALLOWLIST_INVALID", "active_endpoint must be a canonical ip:port string")
            try:
                if ae.startswith("["):
                    host, port_text = ae[1:].split("]:", 1)
                else:
                    host, port_text = ae.rsplit(":", 1)
                ipaddress.ip_address(host)
                port = int(port_text)
                if port < 1 or port > 65535:
                    raise ValueError("port")
            except (ValueError, IndexError):
                raise ConfigError("CONFIG_ALLOWLIST_INVALID", "active_endpoint must be a canonical ip:port string") from None
            active_endpoint = ae
        allow.append(AllowlistEntry(name, transport, path_kind, profile, generation, active_endpoint))

    # Health policy.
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

    monitor = None
    storage = None
    instance_id = None
    if allow_passive:
        instance_id = data["instance_id"]
        if not _is_str(instance_id) or not SAFE_TOKEN_RE.match(instance_id):
            raise ConfigError("CONFIG_VALUE", "instance_id must match [A-Za-z0-9._-]{1,64}")
        mo = _expect_allowed(
            data["monitor"],
            [],
            ["interval_seconds", "default_window", "short_window", "min_samples", "stale_after_s",
             "gap_threshold_s", "suspect_success_pct", "degraded_success_pct", "retention_days", "exit_group"],
            "CONFIG_INVALID",
            "monitor",
        )
        interval = _expect_int(mo.get("interval_seconds", 30), 10, 300, "CONFIG_VALUE", "monitor.interval_seconds")
        default_window = mo.get("default_window", "24h")
        short_window = mo.get("short_window", "1h")
        if default_window not in WINDOWS:
            raise ConfigError("CONFIG_VALUE", "monitor.default_window is invalid")
        if short_window not in WINDOWS:
            raise ConfigError("CONFIG_VALUE", "monitor.short_window is invalid")
        min_samples = _expect_int(mo.get("min_samples", 5), 1, 100, "CONFIG_VALUE", "monitor.min_samples")
        stale_after = _expect_int(mo.get("stale_after_s", 120), 1, 86400, "CONFIG_VALUE", "monitor.stale_after_s")
        gap_threshold = _expect_int(mo.get("gap_threshold_s", 90), 1, 86400, "CONFIG_VALUE", "monitor.gap_threshold_s")
        suspect_pct = mo.get("suspect_success_pct", 90)
        degraded_pct = mo.get("degraded_success_pct", 70)
        if not _is_number(suspect_pct) or not _is_number(degraded_pct):
            raise ConfigError("CONFIG_TYPE", "monitor success percentages must be numbers")
        if not (0 < float(degraded_pct) < float(suspect_pct) <= 100):
            raise ConfigError("CONFIG_VALUE", "monitor percentages must satisfy 0 < degraded < suspect <= 100")
        retention_days = _expect_int(mo.get("retention_days", 30), 1, 365, "CONFIG_VALUE", "monitor.retention_days")
        exit_group = mo.get("exit_group")
        if exit_group is not None:
            if not _is_str(exit_group) or not exit_group.strip():
                raise ConfigError("CONFIG_VALUE", "monitor.exit_group must be a non-empty string or null")
        monitor = MonitorConfig(interval, default_window, short_window, min_samples, stale_after,
                                gap_threshold, float(suspect_pct), float(degraded_pct), retention_days, exit_group)
        st = _expect_object(data["storage"], ["db_path", "lock_path"], "CONFIG_INVALID", "storage")
        db_path = st["db_path"]
        lock_path = st["lock_path"]
        for label, p in (("storage.db_path", db_path), ("storage.lock_path", lock_path)):
            if not _is_str(p) or not p or not os.path.isabs(p):
                raise ConfigError("CONFIG_VALUE", label + " must be an absolute path")
            if any(ch in p for ch in ("\n", "\r", "\x00")):
                raise ConfigError("CONFIG_VALUE", label + " is invalid")
        storage = StorageConfig(db_path, lock_path)

    return mihomo, scout, tuple(allow), health, mass_guard, monitor, storage, instance_id


def _parse_maintenance(value: Any) -> MaintenanceConfig:
    fields = [
        "enabled", "mode", "active_checks_enabled", "scout_executable",
        "sustained_failure_min_duration_s", "sustained_failure_min_windows",
        "active_failure_repeats", "recovery_stable_duration_s", "recovery_min_successes",
        "cooldown_s", "common_failure_min_proxies", "common_failure_window_s",
        "scout_timeout_s", "scout_max_stdout_bytes", "scout_max_stderr_bytes",
        "scout_max_candidates", "scout_retries", "scout_request_timeout_s",
        "scout_account_file", "scout_stream_json", "candidate_ttl_s",
        "active_retention_days", "candidate_retention_days", "generation_history_retention_days",
        "cycle_time_budget_s", "auto_maintenance_enabled",
    ]
    obj = _expect_allowed(value, ["enabled", "mode", "active_checks_enabled", "scout_executable"], fields, "CONFIG_INVALID", "maintenance")
    if type(obj["enabled"]) is not bool or type(obj["active_checks_enabled"]) is not bool:
        raise ConfigError("CONFIG_TYPE", "maintenance.enabled and active_checks_enabled must be booleans")
    if obj["mode"] not in ("MONITOR_ONLY", "DRY_RUN", "AUTO_MAINTENANCE"):
        raise ConfigError("CONFIG_VALUE", "maintenance.mode must be MONITOR_ONLY, DRY_RUN or AUTO_MAINTENANCE")
    auto_flag = obj.get("auto_maintenance_enabled", False)
    if type(auto_flag) is not bool:
        raise ConfigError("CONFIG_TYPE", "maintenance.auto_maintenance_enabled must be a boolean")
    if obj["mode"] == "AUTO_MAINTENANCE":
        if not obj["enabled"] or not obj["active_checks_enabled"] or not auto_flag:
            raise ConfigError("CONFIG_AUTO_MAINTENANCE_NOT_AUTHORIZED",
                              "AUTO_MAINTENANCE requires enabled=true, active_checks_enabled=true and auto_maintenance_enabled=true")
    elif auto_flag:
        raise ConfigError("CONFIG_MODE_CONFLICT", "auto_maintenance_enabled=true requires maintenance.mode=AUTO_MAINTENANCE")
    exe = obj["scout_executable"]
    if not _is_str(exe) or not exe or not os.path.isabs(exe) or any(ch in exe for ch in ("\n", "\r", "\x00")):
        raise ConfigError("CONFIG_VALUE", "maintenance.scout_executable must be an absolute path")
    def ri(name, default, low, high):
        return _expect_int(obj.get(name, default), low, high, "CONFIG_VALUE", "maintenance." + name)
    account_file = obj.get("scout_account_file")
    if account_file is not None:
        if not _is_str(account_file) or not account_file or not os.path.isabs(account_file) or any(ch in account_file for ch in ("\n", "\r", "\x00")):
            raise ConfigError("CONFIG_VALUE", "maintenance.scout_account_file must be an absolute path or null")
    stream_json = obj.get("scout_stream_json", False)
    if type(stream_json) is not bool:
        raise ConfigError("CONFIG_TYPE", "maintenance.scout_stream_json must be a boolean")
    return MaintenanceConfig(
        obj["enabled"], obj["mode"], obj["active_checks_enabled"], exe,
        ri("sustained_failure_min_duration_s", 900, 1, 86400),
        ri("sustained_failure_min_windows", 3, 1, 100),
        ri("active_failure_repeats", 3, 1, 10),
        ri("recovery_stable_duration_s", 900, 1, 86400),
        ri("recovery_min_successes", 5, 1, 100),
        ri("cooldown_s", 1800, 1, 86400),
        ri("common_failure_min_proxies", 2, 1, 100),
        ri("common_failure_window_s", 300, 1, 86400),
        ri("scout_timeout_s", 120, 1, 600),
        ri("scout_max_stdout_bytes", 4194304, 64, 16777216),
        ri("scout_max_stderr_bytes", 65536, 64, 16777216),
        ri("scout_max_candidates", 20, 1, 1000),
        ri("scout_retries", 0, 0, 3),
        ri("scout_request_timeout_s", 2, 1, 60),
        account_file,
        stream_json,
        ri("candidate_ttl_s", 21600, 1, 30 * 86400),
        ri("active_retention_days", 30, 1, 365),
        ri("candidate_retention_days", 30, 1, 365),
        ri("generation_history_retention_days", 365, 1, 3650),
        ri("cycle_time_budget_s", 480, 30, 3000),
        auto_maintenance_enabled=auto_flag,
    )


def _parse_transaction(value: Any, allowlist: Tuple[AllowlistEntry, ...]) -> TransactionConfig:
    obj = _expect_allowed(
        value,
        ["config_path", "proxy_name", "backup_dir"],
        ["config_path", "proxy_name", "backup_dir", "owner_uid", "owner_gid", "functional_repeats", "broker_socket"],
        "CONFIG_INVALID",
        "transaction",
    )
    for label, field in (("transaction.config_path", obj["config_path"]), ("transaction.backup_dir", obj["backup_dir"])):
        if not _is_str(field) or not field or not os.path.isabs(field) or any(ch in field for ch in ("\n", "\r", "\x00")):
            raise ConfigError("CONFIG_VALUE", label + " must be an absolute path")
    broker_socket = obj.get("broker_socket")
    if broker_socket is not None:
        if (not _is_str(broker_socket) or not broker_socket or not os.path.isabs(broker_socket)
                or any(ch in broker_socket for ch in ("\n", "\r", "\x00"))):
            raise ConfigError("CONFIG_VALUE", "transaction.broker_socket must be an absolute path or null")
    proxy_name = obj["proxy_name"]
    if not _is_str(proxy_name) or not proxy_name.strip() or any(ord(ch) < 32 for ch in proxy_name):
        raise ConfigError("CONFIG_VALUE", "transaction.proxy_name is invalid")
    match = [e for e in allowlist if e.name == proxy_name]
    if len(match) != 1:
        raise ConfigError("CONFIG_TRANSACTION_TARGET_INVALID", "transaction.proxy_name must match one allowlist proxy")
    entry = match[0]
    if entry.profile != "DIRECT-WG" or entry.transport != "wireguard" or entry.path_kind != "direct":
        raise ConfigError("CONFIG_TRANSACTION_TARGET_INVALID", "only DIRECT-WG direct wireguard proxy can be managed")
    owner_uid = None
    owner_gid = None
    if obj.get("owner_uid") is not None:
        owner_uid = _expect_int(obj["owner_uid"], 0, 4294967295, "CONFIG_VALUE", "transaction.owner_uid")
    if obj.get("owner_gid") is not None:
        owner_gid = _expect_int(obj["owner_gid"], 0, 4294967295, "CONFIG_VALUE", "transaction.owner_gid")
    repeats = _expect_int(obj.get("functional_repeats", 2), 1, 5, "CONFIG_VALUE", "transaction.functional_repeats")
    return TransactionConfig(obj["config_path"], proxy_name, obj["backup_dir"], owner_uid, owner_gid, repeats,
                             broker_socket)


def _parse_canonical_endpoint_string(value: Any, name: str) -> str:
    if not _is_str(value) or not value or any(ch.isspace() for ch in value):
        raise ConfigError("CONFIG_VALUE", name + " must be a canonical ip:port string")
    try:
        if value.startswith("["):
            if "]:" not in value:
                raise ValueError("bracket")
            host, port_text = value[1:].split("]:", 1)
            ip = ipaddress.ip_address(host)
            if ip.version != 6:
                raise ValueError("ipv6")
            canonical = "[%s]:%d" % (ip.compressed, int(port_text))
        else:
            if value.count(":") != 1:
                raise ValueError("colon")
            host, port_text = value.rsplit(":", 1)
            ip = ipaddress.ip_address(host)
            if ip.version != 4:
                raise ValueError("ipv4")
            canonical = "%s:%d" % (ip.compressed, int(port_text))
        port = int(port_text)
        if port < 1 or port > 65535:
            raise ValueError("port")
        return canonical
    except (ValueError, IndexError):
        raise ConfigError("CONFIG_VALUE", name + " must be a canonical ip:port string") from None


def _parse_qualification(value: Any, allowlist: Tuple[AllowlistEntry, ...]) -> QualificationConfig:
    fields = [
        "mode", "targets", "ports", "max_targets", "max_ports", "max_subprocesses",
        "max_candidates", "max_verification_candidates", "max_repeats",
        "request_timeout_s", "process_timeout_s", "cycle_time_budget_s",
        "proxy_name", "current_endpoint",
    ]
    obj = _expect_allowed(value, ["targets"], fields, "CONFIG_INVALID", "qualification")
    mode = obj.get("mode", "QUALIFICATION_ONLY")
    if mode != "QUALIFICATION_ONLY":
        raise ConfigError("CONFIG_VALUE", "qualification.mode must be QUALIFICATION_ONLY")
    targets_raw = obj["targets"]
    if type(targets_raw) is not list or not targets_raw:
        raise ConfigError("CONFIG_VALUE", "qualification.targets must be a non-empty array")
    targets = []
    for idx, raw in enumerate(targets_raw):
        name = "qualification.targets[%d]" % idx
        if not _is_str(raw) or not raw or any(ch.isspace() for ch in raw):
            raise ConfigError("CONFIG_VALUE", name + " must be an IPv4 address")
        try:
            ip = ipaddress.ip_address(raw)
        except ValueError:
            raise ConfigError("CONFIG_VALUE", name + " must be an IPv4 address") from None
        if ip.version != 4:
            raise ConfigError("CONFIG_VALUE", name + " must be an IPv4 address")
        text = ip.compressed
        if text in targets:
            raise ConfigError("CONFIG_VALUE", "qualification.targets contains duplicates")
        targets.append(text)
    max_targets = _expect_int(obj.get("max_targets", 4), 1, 16, "CONFIG_VALUE", "qualification.max_targets")
    if len(targets) > max_targets:
        raise ConfigError("CONFIG_VALUE", "qualification.targets exceeds qualification.max_targets")
    ports_raw = obj.get("ports", [2408])
    if type(ports_raw) is not list or not ports_raw:
        raise ConfigError("CONFIG_VALUE", "qualification.ports must be a non-empty array")
    ports = []
    for idx, raw in enumerate(ports_raw):
        port = _expect_int(raw, 1, 65535, "CONFIG_VALUE", "qualification.ports[%d]" % idx)
        if port in ports:
            raise ConfigError("CONFIG_VALUE", "qualification.ports contains duplicates")
        ports.append(port)
    max_ports = _expect_int(obj.get("max_ports", 2), 1, 8, "CONFIG_VALUE", "qualification.max_ports")
    if len(ports) > max_ports:
        raise ConfigError("CONFIG_VALUE", "qualification.ports exceeds qualification.max_ports")
    max_subprocesses = _expect_int(obj.get("max_subprocesses", 16), 1, 64, "CONFIG_VALUE", "qualification.max_subprocesses")
    if max_subprocesses < len(ports):
        raise ConfigError("CONFIG_VALUE", "qualification.max_subprocesses is smaller than qualification.ports")
    max_candidates = _expect_int(obj.get("max_candidates", 4), 1, 20, "CONFIG_VALUE", "qualification.max_candidates")
    max_verify = _expect_int(obj.get("max_verification_candidates", 2), 1, 20, "CONFIG_VALUE", "qualification.max_verification_candidates")
    if max_verify > max_candidates:
        raise ConfigError("CONFIG_VALUE", "qualification.max_verification_candidates exceeds max_candidates")
    max_repeats = _expect_int(obj.get("max_repeats", 2), 1, 5, "CONFIG_VALUE", "qualification.max_repeats")
    request_timeout = _expect_int(obj.get("request_timeout_s", 2), 1, 60, "CONFIG_VALUE", "qualification.request_timeout_s")
    process_timeout = _expect_int(obj.get("process_timeout_s", 30), 1, 300, "CONFIG_VALUE", "qualification.process_timeout_s")
    cycle_budget = _expect_int(obj.get("cycle_time_budget_s", 90), 5, 900, "CONFIG_VALUE", "qualification.cycle_time_budget_s")
    if cycle_budget < process_timeout:
        # Not a hard failure: multiple short invocations may fit; enforce at runtime.
        pass
    proxy_name = obj.get("proxy_name")
    if proxy_name is not None:
        if not _is_str(proxy_name) or not proxy_name.strip():
            raise ConfigError("CONFIG_VALUE", "qualification.proxy_name must be a non-empty string")
        match = [e for e in allowlist if e.name == proxy_name]
        if len(match) != 1 or match[0].profile != "DIRECT-WG" or match[0].transport != "wireguard" or match[0].path_kind != "direct":
            raise ConfigError("CONFIG_QUALIFICATION_TARGET", "qualification.proxy_name must match one DIRECT-WG direct wireguard allowlist entry")
        target_entry = match[0]
    else:
        matches = [e for e in allowlist if e.profile == "DIRECT-WG" and e.transport == "wireguard" and e.path_kind == "direct"]
        if len(matches) != 1:
            raise ConfigError("CONFIG_QUALIFICATION_TARGET", "qualification requires exactly one DIRECT-WG allowlist entry or explicit proxy_name")
        target_entry = matches[0]
    current_endpoint = obj.get("current_endpoint")
    if current_endpoint is not None:
        current_endpoint = _parse_canonical_endpoint_string(current_endpoint, "qualification.current_endpoint")
    else:
        current_endpoint = target_entry.active_endpoint
    if not current_endpoint:
        raise ConfigError("CONFIG_VALUE", "qualification requires current_endpoint or allowlist active_endpoint")
    return QualificationConfig(
        tuple(targets), tuple(ports), max_targets, max_ports, max_subprocesses,
        max_candidates, max_verify, max_repeats, request_timeout, process_timeout,
        cycle_budget, target_entry.name, current_endpoint, mode,
    )


def validate_config_data(data: Any) -> Config:
    if type(data) is not dict:
        raise ConfigError("CONFIG_INVALID", "config must be an object")
    sv = data.get("schema_version")
    if not _is_int(sv) or sv not in (1, 2):
        raise ConfigError("CONFIG_SCHEMA_VERSION", "schema_version must be 1 or 2")
    if sv == 2 and not all(k in data for k in ("instance_id", "monitor", "storage")):
        raise ConfigError("CONFIG_SCHEMA_VERSION", "schema_version 2 requires instance_id, monitor, storage")
    if sv == 1:
        _expect_object(
            data,
            ["schema_version", "mihomo", "scout", "allowlist", "health_policy", "mass_guard"],
            "CONFIG_INVALID",
            "config",
        )
        mihomo, scout, allow, health, mass_guard, _monitor, _storage, _instance = _parse_common_sections(data, False, False)
        return Config(1, mihomo, scout, allow, health, mass_guard)
    _expect_allowed(
        data,
        ["schema_version", "instance_id", "mihomo", "monitor", "storage", "allowlist", "scout", "health_policy", "mass_guard"],
        ["schema_version", "instance_id", "mihomo", "monitor", "storage", "allowlist", "scout", "health_policy", "mass_guard", "maintenance", "transaction", "qualification"],
        "CONFIG_INVALID",
        "config",
    )
    mihomo, scout, allow, health, mass_guard, monitor, storage, instance_id = _parse_common_sections(data, True, True)
    maintenance = _parse_maintenance(data["maintenance"]) if "maintenance" in data else None
    transaction = _parse_transaction(data["transaction"], allow) if "transaction" in data else None
    qualification = _parse_qualification(data["qualification"], allow) if "qualification" in data else None
    if maintenance is not None and maintenance.mode == "AUTO_MAINTENANCE" and transaction is None:
        raise ConfigError("CONFIG_TRANSACTION_REQUIRED", "AUTO_MAINTENANCE requires a transaction section")
    if maintenance is not None and maintenance.mode == "DRY_RUN" and maintenance.auto_maintenance_enabled:
        raise ConfigError("CONFIG_MODE_CONFLICT", "DRY_RUN cannot enable automatic maintenance")
    return Config(2, mihomo, scout, allow, health, mass_guard, instance_id, monitor, storage, maintenance, transaction, qualification)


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
