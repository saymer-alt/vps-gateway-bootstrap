"""Human-readable and JSON rendering for WEM MVP-1 reports."""
import json
from typing import Any, Dict, List


def render_json(report: Dict[str, Any]) -> str:
    return json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True)


def _fmt_endpoint(endpoint: Any) -> str:
    if not isinstance(endpoint, dict):
        return "-"
    return "%s:%s" % (endpoint.get("server", "?"), endpoint.get("port", "?"))


def render_human(report: Dict[str, Any]) -> str:
    lines: List[str] = []
    lines.append("WEM %s (MVP-1, mock-only; NOT PRODUCTION READY)" % report.get("tool_version", "?"))
    lines.append("Generated: %s" % report.get("generated_at", "?"))
    lines.append("Overall: %s" % report.get("overall_state", "UNKNOWN"))
    mg = report.get("mass_guard", {})
    reasons = ", ".join(mg.get("reasons", [])) or "-"
    lines.append("Mass guard: %s (%s)" % ("ACTIVE" if mg.get("active") else "inactive", reasons))
    lines.append("Automatic changes allowed: %s" % str(report.get("automatic_changes_allowed", False)).lower())
    lines.append("Proxies:")
    for proxy in report.get("proxies", []):
        reason_text = ", ".join(proxy.get("reason_codes", [])) or "-"
        lines.append(
            "  - %s [%s] transport=%s path=%s endpoint=%s reasons=%s"
            % (
                proxy.get("name", "?"),
                proxy.get("state", "UNKNOWN"),
                proxy.get("transport", "?"),
                proxy.get("path_kind", "?"),
                _fmt_endpoint(proxy.get("endpoint")),
                reason_text,
            )
        )
        sample = proxy.get("sample", {})
        if sample:
            lines.append(
                "    sample: tun_ping_count=%s loss_resolution_pct=%s threshold_statistically_resolved=%s"
                % (
                    sample.get("tun_ping_count"),
                    sample.get("loss_resolution_pct"),
                    str(sample.get("threshold_statistically_resolved")).lower(),
                )
            )
    warnings = report.get("warnings", [])
    errors = report.get("errors", [])
    if warnings:
        lines.append("Warnings:")
        for item in warnings:
            lines.append("  - %s: %s" % (item.get("code", "?"), item.get("message", "")))
    if errors:
        lines.append("Errors:")
        for item in errors:
            lines.append("  - %s: %s" % (item.get("code", "?"), item.get("message", "")))
    return "\n".join(lines)
