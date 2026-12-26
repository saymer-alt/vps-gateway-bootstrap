"""Scout v0.19.0 JSON schema v1 adapter (synthetic inputs only; never runs Scout)."""
import hashlib
import ipaddress
import json
import math
import os
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from .config import strict_json_loads
from .models import ConfigError, ScoutError
from .redact import redact_text

SCOUT_SCHEMA_URL = "https://raw.githubusercontent.com/vernette/warpscout/master/schema/warpscout-v1.schema.json"
ALLOWED_PROTOS = ("wg", "awg", "awg31", "masque", "masque-h2")
RESULT_FIELDS = [
    "$schema", "version", "proto", "total", "working_count",
    "best", "picks", "working", "torn",
]
ENDPOINT_FIELDS = [
    "endpoint", "ip", "port", "seen_as", "node", "node_city",
    "node_country", "ping_ms", "tun_ping_ms", "loss_pct",
    "speed_mbps", "measured", "torn",
]


def _is_int(value: Any) -> bool:
    return type(value) is int


def _is_num(value: Any) -> bool:
    if type(value) not in (int, float):
        return False
    try:
        return math.isfinite(value)
    except OverflowError:
        return False


def normalize_version(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    text = value.strip()
    if text[:1] in ("v", "V"):
        text = text[1:]
    return text


_ISO_FRACTION_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})\.(\d+)(.*)$")


def _parse_iso8601(value: Any) -> Optional[datetime]:
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith("Z") or text.endswith("z"):
        text = text[:-1] + "+00:00"
    # Python 3.8 fromisoformat accepts at most 6 fractional digits; ISO8601
    # allows arbitrary precision (e.g. nanoseconds), so truncate to microseconds.
    match = _ISO_FRACTION_RE.match(text)
    if match:
        fraction = match.group(2)
        text = match.group(1) + "." + fraction[:6] + match.group(3)
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(timezone.utc)


def _canonical_endpoint(endpoint: Any, ip: Any, port: Any) -> Optional[str]:
    if not isinstance(endpoint, str) or not isinstance(ip, str) or not _is_int(port) or port < 1 or port > 65535:
        return None
    try:
        if endpoint.startswith("["):
            if "]:" not in endpoint:
                return None
            host, port_text = endpoint[1:].split("]:", 1)
            addr = ipaddress.ip_address(host)
            if addr.version != 6:
                return None
        else:
            if endpoint.count(":") != 1:
                return None
            host, port_text = endpoint.rsplit(":", 1)
            addr = ipaddress.ip_address(host)
            if addr.version != 4:
                return None
        if not port_text.isdigit() or int(port_text) != port:
            return None
        ip_addr = ipaddress.ip_address(ip)
        if ip_addr != addr:
            return None
        if addr.version == 6:
            return "[%s]:%d" % (addr.compressed, port)
        return "%s:%d" % (addr.compressed, port)
    except ValueError:
        return None


def _validate_endpoint(raw: Any) -> Tuple[Optional[Dict[str, Any]], Optional[Tuple[str, str]]]:
    if type(raw) is not dict:
        return None, ("SCOUT_SCHEMA_INVALID", "endpoint must be an object")
    keys = set(raw.keys())
    missing = [k for k in ENDPOINT_FIELDS if k not in raw]
    if missing:
        return None, ("SCOUT_INCOMPLETE_REPORT", "endpoint missing field(s)")
    if keys - set(ENDPOINT_FIELDS):
        return None, ("SCOUT_SCHEMA_INVALID", "endpoint has unknown field(s)")
    for key in ("endpoint", "ip"):
        if not isinstance(raw[key], str) or not raw[key]:
            return None, ("SCOUT_SCHEMA_INVALID", "endpoint field is invalid")
    if not _is_int(raw["port"]) or raw["port"] < 1 or raw["port"] > 65535:
        return None, ("SCOUT_SCHEMA_INVALID", "port is invalid")
    for key in ("seen_as", "node", "node_city", "node_country"):
        if raw[key] is not None and not isinstance(raw[key], str):
            return None, ("SCOUT_SCHEMA_INVALID", key + " must be string or null")
    for key in ("ping_ms", "speed_mbps"):
        if raw[key] is not None:
            if not _is_num(raw[key]) or raw[key] < 0:
                return None, ("SCOUT_SCHEMA_INVALID", key + " is invalid")
    for key in ("tun_ping_ms",):
        if raw[key] is not None:
            if not _is_num(raw[key]) or raw[key] < 0:
                return None, ("SCOUT_SCHEMA_INVALID", key + " is invalid")
    if raw["loss_pct"] is not None:
        if not _is_num(raw["loss_pct"]) or raw["loss_pct"] < 0 or raw["loss_pct"] > 100:
            return None, ("SCOUT_SCHEMA_INVALID", "loss_pct is invalid")
    if type(raw["measured"]) is not bool or type(raw["torn"]) is not bool:
        return None, ("SCOUT_SCHEMA_INVALID", "measured/torn must be boolean")
    if not raw["measured"]:
        if raw["loss_pct"] is not None or raw["tun_ping_ms"] is not None:
            return None, ("SCOUT_INCONSISTENT", "loss/tun_ping must be null when measured=false")
    elif raw["loss_pct"] is None:
        return None, ("SCOUT_INCONSISTENT", "loss_pct must be numeric when measured=true")
    if raw["torn"] and not raw["measured"]:
        return None, ("SCOUT_INCONSISTENT", "torn=true requires measured=true")
    canonical = _canonical_endpoint(raw["endpoint"], raw["ip"], raw["port"])
    if canonical is None:
        return None, ("SCOUT_SCHEMA_INVALID", "endpoint is not canonical ip:port")
    normalized = dict(raw)
    normalized["canonical_endpoint"] = canonical
    return normalized, None


def validate_scout_result(raw: Any) -> Dict[str, Any]:
    if type(raw) is not dict:
        raise ScoutError("SCOUT_SCHEMA_INVALID", "Scout result must be an object")
    keys = set(raw.keys())
    missing = [k for k in RESULT_FIELDS if k not in raw]
    if missing:
        raise ScoutError("SCOUT_INCOMPLETE_REPORT", "Scout result missing required field(s)")
    if keys - set(RESULT_FIELDS):
        raise ScoutError("SCOUT_SCHEMA_INVALID", "Scout result has unknown field(s)")
    if raw["$schema"] != SCOUT_SCHEMA_URL:
        raise ScoutError("SCOUT_SCHEMA_INCOMPATIBLE", "unexpected $schema URL")
    if not _is_int(raw["version"]) or raw["version"] != 1:
        raise ScoutError("SCOUT_SCHEMA_INCOMPATIBLE", "unsupported Scout schema version")
    if raw["proto"] not in ALLOWED_PROTOS:
        raise ScoutError("SCOUT_SCHEMA_INCOMPATIBLE", "unsupported Scout proto")
    if not _is_int(raw["total"]) or raw["total"] < 0:
        raise ScoutError("SCOUT_SCHEMA_INVALID", "total must be a non-negative integer")
    if not _is_int(raw["working_count"]) or raw["working_count"] < 0:
        raise ScoutError("SCOUT_SCHEMA_INVALID", "working_count must be a non-negative integer")
    if raw["working_count"] > raw["total"]:
        raise ScoutError("SCOUT_INCOMPLETE_REPORT", "working_count exceeds total")
    if raw["best"] is not None and not isinstance(raw["best"], str):
        raise ScoutError("SCOUT_SCHEMA_INVALID", "best must be string or null")
    for key in ("picks", "working", "torn"):
        if type(raw[key]) is not list:
            raise ScoutError("SCOUT_SCHEMA_INVALID", key + " must be an array")
    normalized: Dict[str, Any] = {
        "$schema": raw["$schema"],
        "version": raw["version"],
        "proto": raw["proto"],
        "total": raw["total"],
        "working_count": raw["working_count"],
        "best": raw["best"],
        "picks": [],
        "working": [],
        "torn": [],
    }
    for key in ("picks", "working", "torn"):
        for item in raw[key]:
            endpoint, err = _validate_endpoint(item)
            if err:
                raise ScoutError(err[0], err[1])
            normalized[key].append(endpoint)
    if len(normalized["working"]) != normalized["working_count"]:
        raise ScoutError("SCOUT_INCOMPLETE_REPORT", "working_count does not match working array length")
    if any(ep["torn"] for ep in normalized["working"]):
        raise ScoutError("SCOUT_INCONSISTENT", "working array contains torn=true endpoint")
    if any(not ep["torn"] for ep in normalized["torn"]):
        raise ScoutError("SCOUT_INCONSISTENT", "torn array contains torn=false endpoint")
    return normalized


def _endpoint_sort_key(ep: Dict[str, Any]) -> str:
    clean = dict(ep)
    clean.pop("canonical_endpoint", None)
    return json.dumps(clean, sort_keys=True, separators=(",", ":"))


def semantic_digest(result: Dict[str, Any]) -> str:
    payload = {
        "$schema": result["$schema"],
        "version": result["version"],
        "proto": result["proto"],
        "total": result["total"],
        "working_count": result["working_count"],
        "best": result["best"],
        "picks": sorted([dict(ep) for ep in result["picks"]], key=_endpoint_sort_key),
        "working": sorted([dict(ep) for ep in result["working"]], key=_endpoint_sort_key),
        "torn": sorted([dict(ep) for ep in result["torn"]], key=_endpoint_sort_key),
    }
    text = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _parse_json_bytes(raw: bytes) -> Dict[str, Any]:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ScoutError("SCOUT_MALFORMED_JSON", "Scout input is not valid UTF-8") from exc
    try:
        data = strict_json_loads(text, "SCOUT")
    except ConfigError as exc:
        raise ScoutError("SCOUT_MALFORMED_JSON", exc.message) from exc
    return validate_scout_result(data)


def _parse_stream_bytes(raw: bytes) -> Dict[str, Any]:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ScoutError("SCOUT_MALFORMED_JSON", "Scout stream is not valid UTF-8") from exc
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines:
        raise ScoutError("SCOUT_INCOMPLETE_STREAM", "empty Scout stream")
    events: List[Dict[str, Any]] = []
    had_error_event = False
    for line in lines:
        try:
            event = strict_json_loads(line, "SCOUT")
        except ConfigError as exc:
            raise ScoutError("SCOUT_MALFORMED_JSON", exc.message) from exc
        if type(event) is not dict or not isinstance(event.get("event"), str):
            raise ScoutError("SCOUT_STREAM_INVALID", "stream line is not an event object")
        name = event["event"]
        if name not in ("progress", "endpoint", "error", "done"):
            raise ScoutError("SCOUT_STREAM_INVALID", "unknown stream event")
        if name == "error":
            had_error_event = True
        events.append(event)
    if had_error_event:
        raise ScoutError("SCOUT_STREAM_ERROR", "stream reported an error event")
    done_events = [e for e in events if e["event"] == "done"]
    if not done_events:
        raise ScoutError("SCOUT_INCOMPLETE_STREAM", "stream has no done event")
    if len(done_events) > 1:
        raise ScoutError("SCOUT_STREAM_INVALID", "stream has multiple done events")
    if events[-1]["event"] != "done":
        raise ScoutError("SCOUT_STREAM_INVALID", "done event is not the final event")
    done = events[-1]
    if set(done.keys()) != {"event", "result"}:
        raise ScoutError("SCOUT_STREAM_INVALID", "done event has invalid fields")
    return validate_scout_result(done["result"])


def process_error_from_metadata(metadata: Dict[str, Any]) -> Optional[Dict[str, str]]:
    """Map synthetic process metadata to adapter error; never runs a process."""
    if type(metadata) is not dict:
        return {"code": "SCOUT_PROCESS_ERROR", "message": "invalid process metadata"}
    if metadata.get("timed_out") is True:
        return {"code": "SCOUT_TIMEOUT", "message": "Scout process timed out"}
    if metadata.get("error") or metadata.get("signal"):
        return {"code": "SCOUT_PROCESS_ERROR", "message": "Scout process failed"}
    code = metadata.get("exit_code", 0)
    if not _is_int(code) or code != 0:
        return {"code": "SCOUT_PROCESS_ERROR", "message": "Scout process exited non-zero"}
    if metadata.get("stdout_json") is None:
        return {"code": "SCOUT_NO_RESULT", "message": "Scout produced no result"}
    return None


def _safe_error(code: str, message: str) -> Dict[str, str]:
    return {"code": code, "message": redact_text(message)}


def parse_scout_inputs(
    json_paths: List[str],
    stream_paths: List[str],
    scout_version: Optional[str],
    observed_at: Optional[str],
    scout_config: Any,
    now: datetime,
) -> Dict[str, Any]:
    json_paths = list(json_paths or [])
    stream_paths = list(stream_paths or [])
    provided = bool(json_paths or stream_paths)
    context: Dict[str, Any] = {
        "inputs_provided": provided,
        "status": "NOT_PROVIDED",
        "errors": [],
        "warnings": [],
        "reports": [],
        "fresh_reports": [],
        "stale_reports": [],
        "unique_reports": 0,
        "duplicate_reports": 0,
        "fresh_count": 0,
    }
    if not provided:
        return context
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    now = now.astimezone(timezone.utc)

    version_error = None
    if not scout_version or not normalize_version(scout_version):
        version_error = ("SCOUT_VERSION_UNKNOWN", "Scout version is unknown")
    elif normalize_version(scout_version) != normalize_version(getattr(scout_config, "expected_version", "")):
        version_error = ("SCOUT_VERSION_INCOMPATIBLE", "Scout version is incompatible")
    if version_error:
        err = _safe_error(version_error[0], version_error[1])
        context["errors"].append(err)
        context["status"] = "ERROR"
        return context

    cli_dt: Optional[datetime] = None
    cli_ts_invalid = False
    if observed_at is not None and str(observed_at).strip() != "":
        cli_dt = _parse_iso8601(observed_at)
        if cli_dt is None:
            cli_ts_invalid = True

    inputs = [(p, "json") for p in json_paths] + [(p, "stream") for p in stream_paths]
    seen_raw: Dict[str, str] = {}
    seen_semantic: Dict[str, str] = {}
    for pos, (path, kind) in enumerate(inputs, start=1):
        label = "scout_report_%d" % pos
        meta: Dict[str, Any] = {
            "report": label,
            "kind": kind,
            "status": "ERROR",
            "errors": [],
            "warnings": [],
            "raw_sha256": None,
            "semantic_sha256": None,
            "duplicate_of": None,
            "observed_at": None,
            "timestamp_source": "unknown",
            "timestamp_reliable": False,
            "freshness": "UNKNOWN",
            "proto": None,
            "total": None,
            "working_count": None,
        }
        try:
            with open(path, "rb") as fh:
                raw = fh.read()
        except OSError:
            err = _safe_error("SCOUT_INPUT_READ_ERROR", "cannot read Scout input " + label)
            meta["errors"].append(err)
            context["errors"].append(err)
            context["reports"].append(meta)
            continue
        raw_sha = hashlib.sha256(raw).hexdigest()
        meta["raw_sha256"] = raw_sha
        try:
            result = _parse_json_bytes(raw) if kind == "json" else _parse_stream_bytes(raw)
        except ScoutError as exc:
            err = _safe_error(exc.code, exc.message)
            meta["errors"].append(err)
            context["errors"].append(err)
            context["reports"].append(meta)
            continue
        meta["proto"] = result["proto"]
        meta["total"] = result["total"]
        meta["working_count"] = result["working_count"]
        if result["total"] == 0:
            meta["warnings"].append(_safe_error("SCOUT_EMPTY_SCAN", "Scout report tested no endpoints"))
            context["warnings"].append(_safe_error("SCOUT_EMPTY_SCAN", "Scout report tested no endpoints"))
        sem = semantic_digest(result)
        meta["semantic_sha256"] = sem
        duplicate_of = seen_raw.get(raw_sha) or seen_semantic.get(sem)
        if duplicate_of:
            meta["status"] = "DUPLICATE"
            meta["duplicate_of"] = duplicate_of
            meta["freshness"] = "NOT_APPLICABLE"
            meta["warnings"].append(_safe_error("DUPLICATE_REPORT", "duplicate Scout report collapsed"))
            context["warnings"].append(_safe_error("DUPLICATE_REPORT", "duplicate Scout report collapsed"))
            context["duplicate_reports"] += 1
            context["reports"].append(meta)
            continue
        seen_raw[raw_sha] = label
        seen_semantic[sem] = label
        context["unique_reports"] += 1

        if cli_ts_invalid:
            observed_dt = None
            source = "invalid_cli"
            reliable = False
            freshness = "FRESHNESS_UNKNOWN"
        elif cli_dt is not None:
            observed_dt = cli_dt
            source = "cli"
            reliable = True
            freshness = "UNKNOWN"
        else:
            try:
                mtime = os.stat(path).st_mtime
                observed_dt = datetime.fromtimestamp(mtime, timezone.utc)
            except OSError:
                observed_dt = None
                freshness = "FRESHNESS_UNKNOWN"
            source = "file_mtime"
            reliable = False
            if observed_dt is not None:
                freshness = "UNKNOWN"
        if observed_dt is not None:
            meta["observed_at"] = observed_dt.isoformat()
            age = (now - observed_dt).total_seconds()
            if source == "file_mtime":
                meta["warnings"].append(_safe_error("MTIME_FALLBACK_USED", "freshness uses less reliable file mtime"))
                context["warnings"].append(_safe_error("MTIME_FALLBACK_USED", "freshness uses less reliable file mtime"))
            if age < -60:
                freshness = "FRESHNESS_INVALID"
            elif age > getattr(scout_config, "freshness_max_age_s", 21600):
                freshness = "STALE"
            else:
                freshness = "FRESH"
        meta["timestamp_source"] = source
        meta["timestamp_reliable"] = reliable
        meta["freshness"] = freshness
        if freshness == "FRESH":
            meta["status"] = "VALID"
            internal = {
                "label": label,
                "input_index": pos,
                "result": result,
                "observed_dt": observed_dt,
                "observed_at": meta["observed_at"],
                "timestamp_source": source,
                "timestamp_reliable": reliable,
            }
            context["fresh_reports"].append(internal)
        else:
            meta["status"] = freshness if freshness in ("STALE", "FRESHNESS_UNKNOWN", "FRESHNESS_INVALID") else "INVALID_FRESHNESS"
            if freshness == "STALE":
                meta["warnings"].append(_safe_error("STALE_OBSERVATION", "Scout observation is stale"))
                context["warnings"].append(_safe_error("STALE_OBSERVATION", "Scout observation is stale"))
            elif freshness == "FRESHNESS_INVALID":
                meta["warnings"].append(_safe_error("FRESHNESS_INVALID", "Scout observation time is invalid"))
                context["warnings"].append(_safe_error("FRESHNESS_INVALID", "Scout observation time is invalid"))
            else:
                meta["warnings"].append(_safe_error("FRESHNESS_UNKNOWN", "Scout observation time is unknown"))
                context["warnings"].append(_safe_error("FRESHNESS_UNKNOWN", "Scout observation time is unknown"))
            internal = {
                "label": label,
                "input_index": pos,
                "result": result,
                "observed_dt": observed_dt,
                "observed_at": meta["observed_at"],
                "timestamp_source": source,
                "timestamp_reliable": reliable,
                "freshness": freshness,
            }
            context["stale_reports"].append(internal)
        context["reports"].append(meta)

    context["fresh_count"] = len(context["fresh_reports"])
    had_errors = bool(context["errors"]) or any(r["status"] == "ERROR" for r in context["reports"])
    had_nonfresh = bool(context["stale_reports"]) or bool(context["duplicate_reports"])
    if context["fresh_count"] > 0:
        context["status"] = "PARTIAL" if (had_errors or had_nonfresh) else "OK"
    else:
        context["status"] = "ERROR" if had_errors else ("PARTIAL" if had_nonfresh else "OK")
    return context


def _endpoint_matches_in_report(report_result: Dict[str, Any], canonical: str, allowed_protos: Tuple[str, ...]) -> Tuple[List[Dict[str, Any]], bool]:
    observations: List[Dict[str, Any]] = []
    if report_result["proto"] not in allowed_protos:
        return observations, False
    matched = False
    for ep in report_result["working"]:
        if ep["canonical_endpoint"] == canonical:
            matched = True
            observations.append(dict(ep, kind="working"))
    for ep in report_result["torn"]:
        if ep["canonical_endpoint"] == canonical:
            matched = True
            observations.append(dict(ep, kind="torn"))
    return observations, matched


def report_contains_endpoint(scout_context: Dict[str, Any], canonical: str) -> bool:
    for internal in scout_context.get("fresh_reports", []):
        result = internal["result"]
        for key in ("working", "torn", "picks"):
            for ep in result[key]:
                if ep["canonical_endpoint"] == canonical:
                    return True
    return False


def match_observations(scout_context: Dict[str, Any], canonical: str, transport: str) -> Tuple[List[Dict[str, Any]], bool]:
    proto_map = {
        "wireguard": ("wg", "awg", "awg31"),
        "masque": ("masque", "masque-h2"),
    }
    allowed = proto_map.get(transport, ())
    observations: List[Dict[str, Any]] = []
    for internal in scout_context.get("fresh_reports", []):
        obs, _matched = _endpoint_matches_in_report(internal["result"], canonical, allowed)
        for ep in obs:
            observations.append({
                "report": internal["label"],
                "input_index": internal["input_index"],
                "observed_at": internal["observed_at"],
                "observed_dt": internal.get("observed_dt"),
                "proto": internal["result"]["proto"],
                "kind": ep["kind"],
                "loss_pct": ep.get("loss_pct"),
                "tun_ping_ms": ep.get("tun_ping_ms"),
                "ping_ms": ep.get("ping_ms"),
                "measured": ep.get("measured"),
                "torn": ep.get("torn"),
            })
    stale_match = False
    for internal in scout_context.get("stale_reports", []):
        obs, matched = _endpoint_matches_in_report(internal["result"], canonical, allowed)
        if matched or obs:
            stale_match = True
    return observations, stale_match
