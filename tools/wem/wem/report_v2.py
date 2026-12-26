"""Human-readable and JSON rendering for WEM MVP-2 Monitor/status/history reports."""
import json
from typing import Any, Dict, List


def render_json(report: Dict[str, Any]) -> str:
    return json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True)


def _fmt_rate(metrics):
    if not metrics or metrics.get("success_rate") is None:
        return "n/a"
    return "%.1f%%" % (metrics["success_rate"] * 100.0)


def _fmt_freshness(value):
    if value is None:
        return "-"
    return "%.0fs" % value


def _fmt_age_since_ns(ns, now_iso_seconds=None):
    if ns is None:
        return "-"
    return str(ns)


def _series_rows(proxy):
    by_series = proxy.get("metrics_by_series") or {}
    if not by_series:
        return [{
            "label": proxy.get("source") or "mihomo_history.main",
            "metrics": proxy.get("metrics"),
        }]
    rows = []
    for label in sorted(by_series.keys()):
        m = by_series[label]
        rows.append({"label": label + " (" + str(m.get("source", "mihomo_history")) + ")", "metrics": m})
    return rows


def render_monitor_human(report: Dict[str, Any]) -> str:
    lines: List[str] = []
    lines.append("WEM Monitor %s  Mode: %s  NOT PRODUCTION QUALIFIED" % (report.get("version", "?"), report.get("mode", "MONITOR_ONLY")))
    lines.append("Generated: %s   Mihomo: %s   API: %s" % (
        report.get("generated_at", "?"),
        (report.get("api") or {}).get("version") or "-",
        (report.get("api") or {}).get("status", "UNKNOWN"),
    ))
    lines.append("History windows: %s / %s   Outcome: %s" % (
        report.get("short_window", "-"), report.get("window", "-"), report.get("outcome", "-")))
    if report.get("outcome") == "SKIPPED_OVERLAP":
        lines.append("Run skipped: another monitor run holds the lock")
        lines.append("Automatic changes: DISABLED")
        return "\n".join(lines)
    rows_header = "%-10s %-11s %-12s %-6s %-32s %-8s %-7s %-9s %-10s %s" % (
        "Proxy", "Profile", "Generation", "Alive", "Series (source)", "Success", "Samples", "State", "Freshness", "Gaps")
    lines.append(rows_header)
    notes = []
    for proxy in report.get("proxies", []):
        alive = proxy.get("alive")
        alive_text = "-" if alive is None else str(bool(alive)).lower()
        gen = proxy.get("generation_state", "GENERATION_UNKNOWN")
        generation = proxy.get("generation") if proxy.get("generation") else gen
        for row in _series_rows(proxy):
            m = row["metrics"]
            label = row["label"]
            if len(label) > 32:
                label = label[:31] + "~"
            if m is None:
                lines.append("%-10s %-11s %-12s %-6s %-32s %-8s %-7s %-9s %-10s %s" % (
                    proxy.get("name", "?"), proxy.get("profile", "-"), str(generation)[:12], alive_text,
                    label, "n/a", "0", proxy.get("state", "UNKNOWN"), "-", str(proxy.get("gaps", 0)),
                ))
            else:
                lines.append("%-10s %-11s %-12s %-6s %-32s %-8s %-7s %-9s %-10s %s" % (
                    proxy.get("name", "?"), proxy.get("profile", "-"), str(generation)[:12], alive_text,
                    label, _fmt_rate(m), str(m.get("total_observations", 0)),
                    proxy.get("state", m.get("state", "UNKNOWN")),
                    _fmt_freshness(m.get("freshness_s")), str(m.get("gap_count", 0)),
                ))
        reasons = proxy.get("reason_codes") or []
        if reasons and proxy.get("state") != "HEALTHY":
            notes.append("  %s: %s" % (proxy.get("name", "?"), ", ".join(reasons)))
    selected = report.get("selected_exit")
    if isinstance(selected, dict):
        lines.append("Selected exit: %s (group %s)" % (selected.get("selected") or "UNKNOWN", selected.get("group") or "-"))
    else:
        lines.append("Selected exit: UNKNOWN (not configured or unavailable)")
    reserve = report.get("reserve")
    if isinstance(reserve, dict):
        lines.append("Reserve: %s" % reserve.get("state", "UNKNOWN"))
    else:
        lines.append("Reserve: UNKNOWN")
    lines.append("Overall: %s" % report.get("overall_state", "UNKNOWN"))
    deg = report.get("degradation_summary") or {}
    if deg.get("common_degradation"):
        lines.append("Degradation: COMMON (degraded=%s suspect=%s unknown=%s of %s)" % (
            deg.get("degraded", 0), deg.get("suspect", 0), deg.get("unknown", 0), deg.get("total", 0)))
    if notes:
        lines.append("Notes:")
        lines.extend(notes)
    lines.append("Automatic changes: DISABLED")
    return "\n".join(lines)


def render_status_human(report: Dict[str, Any]) -> str:
    # Same compact shape is suitable for status and monitor summaries.
    return render_monitor_human(report)


def render_history_human(report: Dict[str, Any]) -> str:
    lines: List[str] = []
    lines.append("WEM History %s  Mode: %s  NOT PRODUCTION QUALIFIED" % (report.get("version", "?"), report.get("mode", "MONITOR_ONLY")))
    lines.append("Generated: %s   Window: %s   Automatic changes: DISABLED" % (
        report.get("generated_at", "?"), report.get("window", "-")))
    for proxy in report.get("proxies", []):
        lines.append("%s [%s] generation=%s (%s)" % (
            proxy.get("name", "?"), proxy.get("profile", "-"),
            proxy.get("generation") or "UNKNOWN", proxy.get("generation_state", "GENERATION_UNKNOWN")))
        for series in proxy.get("series", []):
            rate = series.get("success_rate")
            rate_text = "n/a" if rate is None else "%.1f%%" % (rate * 100.0)
            lines.append("  %-28s source=%s samples=%s success=%s state=%s freshness=%s gaps=%s" % (
                series.get("label", "-"), series.get("source", "-"),
                series.get("total_observations", 0), rate_text,
                series.get("state", "UNKNOWN"), _fmt_freshness(series.get("freshness_s")),
                len(series.get("gaps", [])),
            ))
        for item in proxy.get("metrics_by_series", {}).values():
            for reason in item.get("insufficient_reasons", []):
                if reason not in ("SUFFICIENT_EVIDENCE",):
                    lines.append("    note: %s" % reason)
    observations = report.get("observations", [])
    if observations:
        lines.append("Recent observations:")
        for obs in observations:
            lines.append("  %s %s delay=%sms success=%s source=%s" % (
                obs.get("observed_at", "?"), obs.get("proxy_name", "?"), obs.get("delay_ms"),
                str(obs.get("success")).lower(), obs.get("source", "mihomo_history")))
    return "\n".join(lines)
