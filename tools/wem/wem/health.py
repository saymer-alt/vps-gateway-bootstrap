"""WEM MVP-1 health engine and diagnostic mass-degradation guard."""
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from .inventory import build_inventory
from .mihomo_mock import MockMihomo
from .models import TOOL_NAME, TOOL_VERSION, append_unique
from .scout_adapter import match_observations, report_contains_endpoint

HEALTH_REASON_MAP = {
    "FAILED": "ENDPOINT_FAILURE",
    "DEGRADED": "NEGATIVE_MEASUREMENT",
    "SUSPECT": "NO_OBSERVATIONS",
    "UNKNOWN": "NO_OBSERVATIONS",
    "HEALTHY": "CONFIRMED_HEALTHY",
}


def _set_state(result: Dict[str, Any], state: str, reasons: List[str], evidence_class: Optional[str] = None) -> None:
    result["evidence_state"] = state
    result["state"] = state
    for reason in reasons:
        if reason:
            append_unique(result["reason_codes"], reason)
    if evidence_class:
        result["evidence_class"] = evidence_class
        append_unique(result["evidence_classes"], evidence_class)
    else:
        base = HEALTH_REASON_MAP.get(state, "NO_OBSERVATIONS")
        if not result.get("evidence_class"):
            result["evidence_class"] = base
        append_unique(result["evidence_classes"], base)


def _now_iso(now: datetime) -> str:
    return now.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _scout_flags(observations: List[Dict[str, Any]], threshold: float) -> Dict[str, Any]:
    measured = []
    torn = []
    high = []
    borderline = []
    positive_zero = []
    unmeasured = []
    for obs in observations:
        is_torn = bool(obs.get("torn")) or obs.get("kind") == "torn"
        loss = obs.get("loss_pct")
        is_measured = bool(obs.get("measured"))
        if is_torn:
            torn.append(obs)
        if is_measured and loss is not None:
            measured.append(obs)
            if loss >= threshold:
                high.append(obs)
            elif loss > 0:
                borderline.append(obs)
            elif not is_torn:
                positive_zero.append(obs)
        elif not is_measured:
            unmeasured.append(obs)
    # Trend: fresh observations ordered by observation time then input order.
    ordered = sorted(
        observations,
        key=lambda o: (
            o["observed_dt"] or datetime.min.replace(tzinfo=timezone.utc),
            o.get("input_index", 0),
        ),
    )
    trend = False
    seen_positive = False
    for obs in ordered:
        is_torn = bool(obs.get("torn")) or obs.get("kind") == "torn"
        loss = obs.get("loss_pct")
        measured_obs = bool(obs.get("measured")) and loss is not None
        negative = is_torn or (measured_obs and loss >= threshold)
        positive = measured_obs and not is_torn and loss == 0
        if positive:
            seen_positive = True
        if negative and seen_positive:
            trend = True
    return {
        "measured": measured,
        "torn": torn,
        "high": high,
        "borderline": borderline,
        "positive_zero": positive_zero,
        "unmeasured": unmeasured,
        "trend": trend,
    }


def _base_result(entry: Any, record: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    endpoint = None
    if record and record.get("endpoint"):
        endpoint = {"server": record["endpoint"]["server"], "port": record["endpoint"]["port"]}
    result = {
        "name": entry.name,
        "transport": entry.transport,
        "path_kind": entry.path_kind,
        "endpoint": endpoint,
        "state": "UNKNOWN",
        "evidence_state": "UNKNOWN",
        "evidence_class": "NO_OBSERVATIONS",
        "evidence_classes": [],
        "reason_codes": [],
        "notes": [],
        "observations": {
            "mihomo": {
                "attempts": 0,
                "pass": 0,
                "fail": 0,
                "unverified": 0,
                "api_errors": [],
                "delays_ms": [],
            },
            "scout": {
                "matched_reports": 0,
                "working_matches": 0,
                "torn_matches": 0,
                "loss_values": [],
                "measured_values": [],
                "stale_matches": False,
                "trend": False,
            },
        },
        "sample": {},
        "freshness": {},
        "actual_transport": record.get("actual_transport") if record else None,
        "actual_path_kind": record.get("actual_path_kind") if record else None,
    }
    return result


def evaluate(config: Any, mock: MockMihomo, scout_context: Dict[str, Any], now: datetime) -> Dict[str, Any]:
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    now = now.astimezone(timezone.utc)
    inventory = build_inventory(config, mock)
    api_errors: List[Dict[str, str]] = list(inventory.get("api_errors", []))
    proxy_api_errors: List[Dict[str, str]] = []
    warnings: List[Dict[str, str]] = list(scout_context.get("warnings", []))
    errors: List[Dict[str, str]] = list(scout_context.get("errors", []))
    if inventory.get("global_error"):
        # Ensure allowlisted proxies still appear as UNKNOWN in the report.
        records = []
        for entry in config.allowlist:
            records.append({
                "entry": entry,
                "snapshot": None,
                "endpoint": None,
                "actual_transport": None,
                "actual_path_kind": None,
                "alive": None,
                "has_dialer_proxy": False,
                "eligible": False,
                "reasons": [inventory["global_error"]],
                "error": inventory["global_error"],
            })
    else:
        records = inventory.get("records", [])

    results: List[Dict[str, Any]] = []
    threshold = config.health_policy.degraded_loss_pct
    for record in records:
        entry = record["entry"]
        result = _base_result(entry, record)
        results.append(result)
        # Initialize sample/freshness with config context.
        tun_count = config.scout.tun_ping_count
        sample_known = tun_count is not None
        loss_resolution = (100.0 / tun_count) if sample_known else None
        stats_resolved = bool(sample_known and loss_resolution is not None and loss_resolution <= threshold)
        result["sample"] = {
            "tun_ping_count": tun_count,
            "sample_size_known": sample_known,
            "loss_resolution_pct": loss_resolution,
            "threshold_statistically_resolved": stats_resolved,
            "degraded_loss_pct": threshold,
        }
        if not sample_known:
            append_unique(result["notes"], "SAMPLE_SIZE_UNKNOWN")
        result["freshness"] = {
            "max_age_s": config.health_policy.freshness_max_age_s,
            "scout_fresh_matches": 0,
            "scout_stale_matches": False,
        }

        # Record-level failures (global API errors, 404, missing endpoint, path mismatch).
        if record.get("error"):
            code = record["error"]
            reasons = list(record.get("reasons", []))
            if code not in reasons:
                reasons.insert(0, code)
            _set_state(result, "UNKNOWN", reasons,
                       "SHARED_NETWORK_ERROR" if code.startswith("API_") else "NO_OBSERVATIONS")
            continue
        if record.get("reasons"):
            reasons = list(record["reasons"])
            if entry.path_kind in ("nested", "masque") and record.get("endpoint"):
                canonical = record["endpoint"].get("canonical")
                if canonical and report_contains_endpoint(scout_context, canonical):
                    append_unique(reasons, "SCOUT_PATH_NOT_APPLICABLE")
            cls = "CONFIG_ERROR" if any(r in ("ENDPOINT_MISSING", "ENDPOINT_INVALID", "PATH_KIND_MISMATCH") for r in reasons) else "NO_OBSERVATIONS"
            _set_state(result, "UNKNOWN", reasons, cls)
            continue
        if not record.get("eligible"):
            _set_state(result, "UNKNOWN", ["TRANSPORT_UNSUPPORTED"], "CONFIG_ERROR")
            continue

        # Direct WireGuard endpoint: active mock probes + Scout observations.
        assert record.get("endpoint") is not None
        canonical = record["endpoint"]["canonical"]
        pass_count = 0
        fail_count = 0
        unverified_count = 0
        delays: List[int] = []
        delay_api_codes: List[str] = []
        fail_reason_codes: List[str] = []
        expected_default = ""
        if config.health_policy.targets:
            expected_default = ",".join(str(s) for s in config.health_policy.targets[0].expected_status)
        for target in config.health_policy.targets:
            expected_str = ",".join(str(s) for s in target.expected_status) or expected_default
            for _ in range(config.health_policy.repeats):
                dr = mock.delay(entry.name, target.url, config.health_policy.request_timeout_ms, expected_str)
                if dr.kind == "DELAY_OK":
                    if record.get("alive") is True:
                        pass_count += 1
                    else:
                        unverified_count += 1
                    if dr.delay_ms is not None:
                        delays.append(dr.delay_ms)
                elif dr.kind == "PROBE_FAILED":
                    fail_count += 1
                    append_unique(fail_reason_codes, "PROBE_FAILED")
                elif dr.kind == "PROBE_TIMEOUT":
                    fail_count += 1
                    append_unique(fail_reason_codes, "PROBE_TIMEOUT")
                elif dr.kind == "API_ERROR":
                    code = dr.api_code or "API_MALFORMED"
                    append_unique(delay_api_codes, code)
                    error_entry = {"code": code, "message": dr.detail or code}
                    if code == "PROXY_NOT_FOUND":
                        # Per API-CONTRACT: per-proxy 404 is UNKNOWN, not a
                        # global Mihomo API error / mass-guard G1 condition.
                        proxy_api_errors.append(error_entry)
                    else:
                        api_errors.append(error_entry)
        active_total = pass_count + fail_count + unverified_count
        result["observations"]["mihomo"] = {
            "attempts": active_total,
            "pass": pass_count,
            "fail": fail_count,
            "unverified": unverified_count,
            "api_errors": delay_api_codes,
            "delays_ms": delays,
        }

        observations, stale_match = match_observations(scout_context, canonical, entry.transport)
        flags = _scout_flags(observations, threshold)
        result["observations"]["scout"] = {
            "matched_reports": len(observations),
            "working_matches": len([o for o in observations if o.get("kind") == "working"]),
            "torn_matches": len(flags["torn"]),
            "loss_values": [o.get("loss_pct") for o in observations if o.get("loss_pct") is not None],
            "measured_values": [o.get("loss_pct") for o in flags["measured"]],
            "stale_matches": stale_match,
            "trend": flags["trend"],
        }
        result["freshness"]["scout_fresh_matches"] = len(observations)
        result["freshness"]["scout_stale_matches"] = stale_match
        if flags["measured"] and not stats_resolved:
            append_unique(result["reason_codes"], "THRESHOLD_STATISTICALLY_UNRESOLVED")
            warnings.append({
                "code": "THRESHOLD_STATISTICALLY_UNRESOLVED",
                "message": "loss threshold is not statistically resolved at declared sample size",
            })

        scout_negative = bool(flags["torn"] or flags["high"])
        scout_borderline = bool(flags["borderline"])
        scout_positive = bool(flags["positive_zero"])
        scout_unmeasured = bool(flags["unmeasured"])
        scout_reasons: List[str] = []
        if flags["torn"]:
            scout_reasons.append("SCOUT_TORN")
        if flags["high"]:
            scout_reasons.append("SCOUT_HIGH_LOSS")
        if flags["trend"]:
            scout_reasons.append("DEGRADATION_TREND")
        if flags["borderline"]:
            scout_reasons.append("LOSS_BORDERLINE")
        if scout_unmeasured and not flags["measured"]:
            scout_reasons.append("LOSS_NOT_MEASURED")

        if delay_api_codes:
            _set_state(result, "UNKNOWN", list(delay_api_codes), "SHARED_NETWORK_ERROR")
            continue

        if active_total > 0:
            if (fail_count >= config.health_policy.failed_confirmations
                    and pass_count == 0 and unverified_count == 0 and fail_count == active_total):
                _set_state(result, "FAILED", ["ENDPOINT_FAILURE"] + fail_reason_codes, "ENDPOINT_FAILURE")
            elif fail_count > 0:
                reasons = ["PARTIAL_PROBE_FAILURE", "NEGATIVE_MEASUREMENT"] + fail_reason_codes
                if unverified_count > 0:
                    reasons.append("EXPECTED_STATUS_UNVERIFIED")
                reasons.extend(scout_reasons)
                _set_state(result, "DEGRADED", reasons, "NEGATIVE_MEASUREMENT")
            elif unverified_count > 0:
                reasons = ["EXPECTED_STATUS_UNVERIFIED"] + scout_reasons
                if scout_negative or flags["trend"]:
                    _set_state(result, "DEGRADED", reasons, "NEGATIVE_MEASUREMENT")
                else:
                    _set_state(result, "SUSPECT", reasons, "NO_OBSERVATIONS")
            elif pass_count == active_total:
                if scout_negative or flags["trend"]:
                    _set_state(result, "DEGRADED", scout_reasons + ["ACTIVE_PROBES_PASS_BUT_SCOUT_NEGATIVE"],
                               "NEGATIVE_MEASUREMENT")
                elif scout_borderline:
                    _set_state(result, "SUSPECT", scout_reasons, "NEGATIVE_MEASUREMENT")
                else:
                    reasons = ["HEALTHY_CONFIRMED"]
                    if not scout_context.get("inputs_provided"):
                        result["notes"].append("SCOUT_NOT_PROVIDED")
                    elif scout_unmeasured and not scout_positive:
                        reasons.append("SCOUT_UNMEASURED")
                        result["notes"].append("SCOUT_UNMEASURED")
                    elif not observations:
                        result["notes"].append("SCOUT_NO_MATCH")
                    _set_state(result, "HEALTHY", reasons, "CONFIRMED_HEALTHY")
            else:
                _set_state(result, "UNKNOWN", ["INSUFFICIENT_DATA"], "NO_OBSERVATIONS")
            continue

        # No active observations (defensive path; eligible normally has attempts).
        if scout_negative or flags["trend"]:
            reasons = scout_reasons or (["SCOUT_HIGH_LOSS"] if flags["high"] else ["SCOUT_TORN"])
            _set_state(result, "DEGRADED", reasons, "NEGATIVE_MEASUREMENT")
        elif scout_borderline:
            _set_state(result, "SUSPECT", scout_reasons or ["LOSS_BORDERLINE"], "NEGATIVE_MEASUREMENT")
        elif scout_positive:
            _set_state(result, "SUSPECT", ["SCOUT_ONLY_NOT_QUALIFIED"], "NO_OBSERVATIONS")
        elif scout_unmeasured:
            _set_state(result, "UNKNOWN", ["NO_OBSERVATIONS", "LOSS_NOT_MEASURED"], "NO_OBSERVATIONS")
        elif stale_match:
            _set_state(result, "UNKNOWN", ["NO_OBSERVATIONS", "STALE_OBSERVATION"], "NO_OBSERVATIONS")
        elif scout_context.get("inputs_provided"):
            reasons = ["NO_OBSERVATIONS"]
            if scout_context.get("fresh_reports"):
                reasons.append("SCOUT_NO_MATCH")
            elif scout_context.get("errors"):
                reasons.append("SCOUT_ADAPTER_ERROR")
            _set_state(result, "UNKNOWN", reasons, "NO_OBSERVATIONS")
        else:
            _set_state(result, "UNKNOWN", ["NO_OBSERVATIONS", "SCOUT_NOT_PROVIDED"], "NO_OBSERVATIONS")

    # Mass degradation guard (G1-G5).
    guard_reasons: List[str] = []
    if api_errors:
        append_unique(guard_reasons, "MIHOMO_API_ERROR")
    if mock.global_network_error:
        append_unique(guard_reasons, "GLOBAL_NETWORK_ERROR")
    direct = [r for r in results if r["transport"] == "wireguard" and r["path_kind"] == "direct"]
    d_count = len(direct)
    neg_prelim = len([r for r in direct if r["evidence_state"] in ("DEGRADED", "FAILED")])
    unknown_prelim = len([r for r in direct if r["evidence_state"] == "UNKNOWN"])
    if d_count >= config.mass_guard.min_managed_proxies and neg_prelim >= config.mass_guard.min_affected_proxies:
        append_unique(guard_reasons, "MULTIPLE_PROXIES_AFFECTED")
    scout_global_no_working = False
    for internal in scout_context.get("fresh_reports", []):
        res = internal["result"]
        if res["total"] > 0 and res["working_count"] == 0:
            scout_global_no_working = True
            break
    if scout_global_no_working:
        append_unique(guard_reasons, "SCOUT_NO_WORKING")
    if d_count == 0 or (d_count > 0 and unknown_prelim == d_count):
        append_unique(guard_reasons, "UNCERTAIN_GLOBAL_STATE")
    guard_active = bool(guard_reasons)

    for result in results:
        if guard_active and result["transport"] == "wireguard" and result["path_kind"] == "direct":
            if result["evidence_state"] in ("DEGRADED", "FAILED"):
                result["state"] = "UNKNOWN"
                append_unique(result["reason_codes"], "MASS_DEGRADATION_GUARD")
                for reason in guard_reasons:
                    append_unique(result["reason_codes"], reason)
                result["evidence_class"] = "SHARED_NETWORK_ERROR"
                append_unique(result["evidence_classes"], "SHARED_NETWORK_ERROR")
            else:
                result["state"] = result["evidence_state"]
        else:
            result["state"] = result["evidence_state"]
        if not result["evidence_classes"]:
            result["evidence_classes"].append(result["evidence_class"])

    if guard_active:
        overall = "UNKNOWN"
    elif not results:
        overall = "UNKNOWN"
    elif any(r["state"] == "FAILED" for r in results):
        overall = "FAILED"
    elif any(r["state"] == "DEGRADED" for r in results):
        overall = "DEGRADED"
    elif any(r["state"] == "UNKNOWN" for r in results):
        overall = "UNKNOWN"
    elif any(r["state"] == "SUSPECT" for r in results):
        overall = "SUSPECT"
    elif all(r["state"] == "HEALTHY" for r in results) and results:
        overall = "HEALTHY"
    else:
        overall = "UNKNOWN"

    # Deduplicate warnings/errors while preserving order.
    def unique_dicts(items: List[Dict[str, str]]) -> List[Dict[str, str]]:
        seen = set()
        out = []
        for item in items:
            key = (item.get("code"), item.get("message"))
            if key not in seen:
                seen.add(key)
                out.append(item)
        return out

    report = {
        "schema_version": 1,
        "tool": TOOL_NAME,
        "tool_version": TOOL_VERSION,
        "generated_at": _now_iso(now),
        "overall_state": overall,
        "mass_guard": {"active": guard_active, "reasons": guard_reasons},
        "automatic_changes_allowed": False,
        "proxies": results,
        "inputs": {
            "mihomo": {
                "mode": config.mihomo.mode,
                "fixture": "provided",
                "status": "ERROR" if (api_errors or proxy_api_errors) else "OK",
                "version": inventory.get("version"),
                "global_network_error": bool(mock.global_network_error),
            },
            "scout": {
                "status": scout_context.get("status", "NOT_PROVIDED"),
                "reports": scout_context.get("reports", []),
                "warnings": scout_context.get("warnings", []),
                "errors": scout_context.get("errors", []),
                "unique_reports": scout_context.get("unique_reports", 0),
                "duplicate_reports": scout_context.get("duplicate_reports", 0),
                "fresh_reports": scout_context.get("fresh_count", 0),
            },
        },
        "warnings": unique_dicts(warnings),
        "errors": unique_dicts(errors + api_errors + proxy_api_errors),
    }
    return report
