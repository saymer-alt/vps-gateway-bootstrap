"""History normalization, deduplication keys, metrics and conservative state classification."""
import calendar
import hashlib
import json
import re
from datetime import datetime, timezone

from .models import HistoryError

_RFC3339_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})$"
)
WINDOW_SECONDS = {"15m": 900, "1h": 3600, "24h": 86400, "7d": 604800}


def parse_window(value):
    if value not in WINDOW_SECONDS:
        raise HistoryError("CONFIG_VALUE", "unsupported window")
    return WINDOW_SECONDS[value]


def parse_rfc3339_ns(text):
    if not isinstance(text, str):
        raise HistoryError("API_MALFORMED", "history time must be a string")
    match = _RFC3339_RE.match(text)
    if not match:
        raise HistoryError("API_MALFORMED", "history time is not strict RFC3339")
    year, month, day, hour, minute, second = (int(match.group(i)) for i in range(1, 7))
    frac = match.group(7) or ""
    tz = match.group(8)
    try:
        datetime(year, month, day, hour, minute, second)
    except ValueError:
        raise HistoryError("API_MALFORMED", "history time has invalid fields") from None
    if tz == "Z":
        offset_seconds = 0
    else:
        sign = 1 if tz[0] == "+" else -1
        off_h = int(tz[1:3])
        off_m = int(tz[4:6])
        if off_h > 23 or off_m > 59:
            raise HistoryError("API_MALFORMED", "history time has invalid offset")
        offset_seconds = sign * (off_h * 3600 + off_m * 60)
    # Epoch seconds of the local wall clock interpreted as UTC, then remove offset.
    dt = datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc)
    epoch_seconds = calendar.timegm(dt.utctimetuple()) - offset_seconds
    frac_ns = int(frac.ljust(9, "0")) if frac else 0
    return epoch_seconds * 1000000000 + frac_ns


def normalize_entry(entry, series, test_url_digest=None):
    if type(entry) is not dict:
        raise HistoryError("API_MALFORMED", "history entry must be an object")
    if "time" not in entry or "delay" not in entry:
        raise HistoryError("API_MALFORMED", "history entry missing time or delay")
    delay = entry["delay"]
    if type(delay) is not int or delay < 0 or delay > 65535:
        raise HistoryError("API_MALFORMED", "history delay is invalid")
    observed_at_ns = parse_rfc3339_ns(entry["time"])
    return {
        "observed_at_ns": observed_at_ns,
        "delay_ms": delay,
        "success": 1 if delay > 0 else 0,
        "series": series,
        "test_url_digest": test_url_digest,
    }


def normalize_history(entries, series, test_url_digest=None):
    if entries is None:
        return []
    if type(entries) is not list:
        raise HistoryError("API_MALFORMED", "history must be an array")
    return [normalize_entry(item, series, test_url_digest) for item in entries]


def url_digest(url):
    if not isinstance(url, str):
        raise HistoryError("API_MALFORMED", "test URL must be a string")
    return hashlib.sha256(url.encode("utf-8")).hexdigest()


def observation_key(instance_id, proxy_name, generation_id, observed_at_ns, series, test_url_digest=None):
    payload = json.dumps(
        [
            "mihomo_history",
            instance_id,
            proxy_name,
            generation_id if generation_id else "UNKNOWN",
            str(observed_at_ns),
            series,
            test_url_digest or "",
        ],
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _median(values):
    if not values:
        return None
    ordered = sorted(values)
    mid = len(ordered) // 2
    if len(ordered) % 2 == 1:
        return float(ordered[mid])
    return (ordered[mid - 1] + ordered[mid]) / 2.0


def compute_metrics(
    observations,
    now_ns,
    window_s,
    gap_threshold_s,
    min_samples,
    stale_after_s,
    suspect_pct,
    degraded_pct,
    generation_known=True,
    ambiguous=False,
    api_available=True,
    alive=None,
):
    """Compute metrics for one proxy series; never mixes series or Scout data."""
    ordered_all = sorted(observations, key=lambda o: (o["observed_at_ns"], o["delay_ms"]))
    window_start = now_ns - window_s * 1000000000
    in_window = [o for o in ordered_all if window_start <= o["observed_at_ns"] <= now_ns]
    total = len(in_window)
    successful = [o for o in in_window if o["success"] == 1]
    failed = [o for o in in_window if o["success"] == 0]
    success_rate = (len(successful) / float(total)) if total else None
    delays = [o["delay_ms"] for o in successful]
    mean_delay = (sum(delays) / float(len(delays))) if delays else None
    median_delay = _median(delays)
    consecutive_successes = 0
    consecutive_failures = 0
    for obs in reversed(in_window):
        if obs["success"] == 1:
            if consecutive_failures:
                break
            consecutive_successes += 1
        else:
            if consecutive_successes:
                break
            consecutive_failures += 1
    last_success = successful[-1]["observed_at_ns"] if successful else None
    last_failed = failed[-1]["observed_at_ns"] if failed else None
    latest = ordered_all[-1]["observed_at_ns"] if ordered_all else None
    freshness_s = ((now_ns - latest) / 1000000000.0) if latest is not None else None
    gaps = []
    for prev, cur in zip(in_window, in_window[1:]):
        delta = cur["observed_at_ns"] - prev["observed_at_ns"]
        if delta > gap_threshold_s * 1000000000:
            gaps.append({
                "start_ns": prev["observed_at_ns"],
                "end_ns": cur["observed_at_ns"],
                "duration_s": delta / 1000000000.0,
            })
    if in_window:
        actual_coverage_s = (min(now_ns, in_window[-1]["observed_at_ns"]) - max(window_start, in_window[0]["observed_at_ns"])) / 1000000000.0
    else:
        actual_coverage_s = 0.0

    reasons = []
    if not api_available:
        reasons.append("API_UNAVAILABLE")
    if not generation_known:
        reasons.append("GENERATION_UNKNOWN")
    if ambiguous:
        reasons.append("AMBIGUOUS_HISTORY")
    if total == 0:
        reasons.append("NO_OBSERVATIONS")
    elif total < min_samples:
        reasons.append("INSUFFICIENT_EVIDENCE")
    if freshness_s is None or freshness_s > stale_after_s:
        reasons.append("STALE_OBSERVATION")
    insufficient = bool(reasons)
    state = "UNKNOWN"
    if not insufficient:
        rate_pct = success_rate * 100.0
        contradiction = False
        if alive is not None:
            last_success_bool = in_window[-1]["success"] == 1
            contradiction = bool(alive) != bool(last_success_bool)
        if contradiction:
            reasons.append("ALIVE_HISTORY_CONTRADICTION")
        if rate_pct < degraded_pct:
            state = "DEGRADED"
            reasons.append("SUCCESS_RATE_BELOW_DEGRADED")
        elif rate_pct < suspect_pct or consecutive_failures >= 3 or contradiction:
            state = "SUSPECT"
            if rate_pct < suspect_pct:
                reasons.append("SUCCESS_RATE_BELOW_SUSPECT")
            if consecutive_failures >= 3:
                reasons.append("TRAILING_FAILURE_STREAK")
        else:
            state = "HEALTHY"
            reasons.append("SUFFICIENT_EVIDENCE")
    return {
        "total_observations": total,
        "successful_observations": len(successful),
        "failed_observations": len(failed),
        "success_rate": success_rate,
        "mean_successful_delay_ms": mean_delay,
        "median_successful_delay_ms": median_delay,
        "consecutive_successes": consecutive_successes,
        "consecutive_failures": consecutive_failures,
        "last_successful_at_ns": last_success,
        "last_failed_at_ns": last_failed,
        "freshness_s": freshness_s,
        "window_seconds": window_s,
        "actual_coverage_s": actual_coverage_s,
        "gaps": gaps,
        "gap_count": len(gaps),
        "insufficient_evidence": insufficient,
        "insufficient_reasons": list(reasons),
        "state": state,
        "reason_codes": list(reasons),
    }


def series_key(series, test_url_digest=None):
    if series == "main":
        return "main"
    return "extra:" + (test_url_digest or "")[:12]


def source_label(series, test_url_digest=None):
    if series == "main":
        return "mihomo_history.main"
    return "mihomo_history.extra"


def group_by_series(observations):
    groups = {}
    for obs in observations:
        key = (obs.get("series") or "main", obs.get("test_url_digest"))
        groups.setdefault(key, []).append(obs)
    return groups
