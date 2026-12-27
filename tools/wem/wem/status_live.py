"""Read-only live status and history queries over the local SQLite database."""
import sqlite3
import time

from .config import ConfigError, WINDOWS
from .history import (
    WINDOW_SECONDS,
    compute_metrics,
    group_by_series,
    series_key,
    source_label,
)
from .models import StorageError, TOOL_VERSION
from .monitor import _build_series_metrics, _summarize, iso_utc_ns
from .storage import (
    close_db,
    fetch_generations,
    fetch_latest_group_state,
    fetch_latest_run,
    fetch_observations,
    open_db,
)


def _generation_map(conn, instance_id):
    result = {}
    for row in fetch_generations(conn, instance_id, active_only=True):
        state = "GENERATION_UNKNOWN"
        if row["generation_source"] == "operator_config" and row["generation_id"]:
            state = "KNOWN_OPERATOR_ASSERTED"
        elif row["generation_id"]:
            state = "AMBIGUOUS_HISTORY"
        result[row["proxy_name"]] = (row, state)
    return result


def _proxies_from_db(conn, config, now_ns, window_name, api_available, api_error_code):
    window_s = WINDOW_SECONDS[window_name]
    gen_map = _generation_map(conn, config.instance_id)
    max_window_s = max(window_s, WINDOW_SECONDS[config.monitor.short_window])
    observations = fetch_observations(
        conn, config.instance_id, since_ns=now_ns - max_window_s * 1000000000, until_ns=now_ns
    )
    by_proxy = {}
    for obs in observations:
        by_proxy.setdefault(obs["proxy_name"], []).append(obs)
    proxies = []
    for entry in config.allowlist:
        gen_pair = gen_map.get(entry.name)
        if gen_pair is None:
            generation = entry.generation
            gen_state = "KNOWN_OPERATOR_ASSERTED" if entry.generation else "GENERATION_UNKNOWN"
            gen_uid = None
            generation_known = False
            ambiguous = False
        else:
            gen_row, gen_state = gen_pair
            generation = gen_row["generation_id"]
            gen_uid = gen_row["generation_uid"]
            generation_known = gen_row["generation_source"] == "operator_config"
            ambiguous = gen_state == "AMBIGUOUS_HISTORY"
        proxy_obs = [o for o in by_proxy.get(entry.name, []) if gen_uid is not None and o["generation_uid"] == gen_uid]
        series_metrics = _build_series_metrics(
            proxy_obs, config, now_ns, window_s, None,
            generation_known, ambiguous, api_available,
        )
        primary = series_metrics.get("main")
        if primary is None and series_metrics:
            primary = series_metrics[sorted(series_metrics.keys())[0]]
        reasons = []
        if not generation_known:
            reasons.append("GENERATION_UNKNOWN")
        if ambiguous:
            reasons.append("AMBIGUOUS_HISTORY")
        if not api_available:
            reasons.append("API_UNAVAILABLE")
            if api_error_code:
                reasons.append(api_error_code)
        if primary is None:
            state = "UNKNOWN"
            if "NO_OBSERVATIONS" not in reasons:
                reasons.append("NO_OBSERVATIONS")
        else:
            state = primary["state"]
            for code in primary["reason_codes"]:
                if code not in reasons:
                    reasons.append(code)
        if not api_available:
            state = "UNKNOWN"
        proxies.append({
            "name": entry.name,
            "profile": entry.profile,
            "transport": entry.transport,
            "path_kind": entry.path_kind,
            "generation": generation,
            "generation_state": gen_state,
            "generation_changed": False,
            "alive": None,
            "state": state,
            "reason_codes": reasons,
            "source": primary["source"] if primary else "mihomo_history.main",
            "metrics": primary,
            "metrics_by_series": series_metrics,
            "freshness_s": primary["freshness_s"] if primary else None,
            "gaps": primary["gap_count"] if primary else 0,
            "error": None if primary else "NO_OBSERVATIONS",
        })
    return proxies


def build_status_report(config, window=None, now_ns=None):
    if config.schema_version != 2 or config.monitor is None or config.storage is None:
        raise ConfigError("CONFIG_SCHEMA_VERSION", "live status requires schema version 2")
    if config.mihomo.mode != "passive":
        raise ConfigError("CONFIG_MODE_CONFLICT", "live status requires mihomo.mode=passive")
    window_name = window or config.monitor.default_window
    if window_name not in WINDOWS:
        raise ConfigError("CONFIG_VALUE", "unsupported window")
    if now_ns is None:
        now_ns = time.time_ns()
    now_ns = int(now_ns)
    conn = None
    try:
        conn = open_db(config.storage.db_path, readonly=True)
        try:
            latest_run = fetch_latest_run(conn)
        except sqlite3.Error:
            raise StorageError("STORAGE_ERROR", "cannot read monitor runs") from None
        if latest_run is None:
            api_status = "UNKNOWN"
            api_available = False
            error_code = "NO_HISTORY"
            mihomo_version = None
            run_outcome = None
        else:
            api_status = latest_run["api_status"]
            api_available = api_status == "AVAILABLE"
            error_code = latest_run["error_code"]
            mihomo_version = latest_run["mihomo_version"]
            run_outcome = latest_run["outcome"]
        try:
            proxies = _proxies_from_db(conn, config, now_ns, window_name, api_available, error_code)
        except sqlite3.Error:
            raise StorageError("STORAGE_ERROR", "cannot read observations") from None
        group_name = config.monitor.exit_group
        group_state = None
        try:
            group_state = fetch_latest_group_state(conn, group_name) if group_name else None
        except sqlite3.Error:
            raise StorageError("STORAGE_ERROR", "cannot read group state") from None
        if group_state is not None:
            selected_exit = {
                "group": group_name,
                "selected": group_state["selected"],
                "fixed": group_state["fixed"],
                "test_url_digest": group_state["test_url_digest"],
            }
            reserve = {
                "group": group_name,
                "state": group_state["reserve_state"],
                "members_total": group_state["members_total"],
                "members_available": group_state["members_available"],
                "members_evaluated": None,
                "reason": None,
                "test_url_digest": group_state["test_url_digest"],
            }
        elif group_name:
            selected_exit = {"group": group_name, "selected": None, "fixed": None, "test_url_digest": None}
            reserve = {
                "group": group_name, "state": "UNKNOWN", "reason": "NO_GROUP_STATE",
                "members_total": 0, "members_available": 0, "members_evaluated": 0, "test_url_digest": None,
            }
        else:
            selected_exit = None
            reserve = None
        overall, degradation = _summarize(proxies)
        exit_code = 0 if overall == "HEALTHY" else 3
        return {
            "schema_version": 2,
            "tool": "wem",
            "version": TOOL_VERSION,
            "mode": "MONITOR_ONLY",
            "generated_at": iso_utc_ns(now_ns),
            "automatic_changes_allowed": False,
            "outcome": "STATUS",
            "exit_code": exit_code,
            "api": {
                "status": api_status if latest_run is not None else "UNKNOWN",
                "version": mihomo_version,
                "error_code": error_code,
            },
            "latest_run": {
                "run_id": latest_run["run_id"] if latest_run else None,
                "outcome": run_outcome,
                "started_at_ns": latest_run["started_at_ns"] if latest_run else None,
                "started_at": iso_utc_ns(latest_run["started_at_ns"]) if latest_run else None,
            },
            "window": window_name,
            "short_window": config.monitor.short_window,
            "proxies": proxies,
            "selected_exit": selected_exit,
            "reserve": reserve,
            "overall_state": overall,
            "degradation_summary": degradation,
            "warnings": [],
            "errors": [] if latest_run is not None else [{"code": "NO_HISTORY", "message": "no monitor runs recorded"}],
        }
    finally:
        close_db(conn)


def build_history_report(config, proxy=None, window=None, limit=100, now_ns=None):
    if config.schema_version != 2 or config.monitor is None or config.storage is None:
        raise ConfigError("CONFIG_SCHEMA_VERSION", "live history requires schema version 2")
    if config.mihomo.mode != "passive":
        raise ConfigError("CONFIG_MODE_CONFLICT", "live history requires mihomo.mode=passive")
    window_name = window or config.monitor.default_window
    if window_name not in WINDOWS:
        raise ConfigError("CONFIG_VALUE", "unsupported window")
    if type(limit) is not int or limit < 1 or limit > 10000:
        raise ConfigError("CONFIG_VALUE", "limit must be an integer 1..10000")
    allow_names = [e.name for e in config.allowlist]
    if proxy is not None and proxy not in allow_names:
        raise ConfigError("PROXY_NOT_IN_ALLOWLIST", "proxy is not in the allowlist")
    if now_ns is None:
        now_ns = time.time_ns()
    now_ns = int(now_ns)
    window_s = WINDOW_SECONDS[window_name]
    conn = None
    try:
        conn = open_db(config.storage.db_path, readonly=True)
        try:
            observations = fetch_observations(
                conn, config.instance_id, proxy_name=proxy,
                since_ns=now_ns - window_s * 1000000000, until_ns=now_ns,
            )
            gen_map = _generation_map(conn, config.instance_id)
        except sqlite3.Error:
            raise StorageError("STORAGE_ERROR", "cannot read history") from None
        names = [proxy] if proxy is not None else allow_names
        proxies_out = []
        for name in names:
            entry = next((e for e in config.allowlist if e.name == name), None)
            if entry is None:
                continue
            gen_pair = gen_map.get(name)
            if gen_pair is None:
                gen_uid = None
                generation = entry.generation
                gen_state = "KNOWN_OPERATOR_ASSERTED" if entry.generation else "GENERATION_UNKNOWN"
                generation_known = False
                ambiguous = False
            else:
                gen_row, gen_state = gen_pair
                gen_uid = gen_row["generation_uid"]
                generation = gen_row["generation_id"]
                generation_known = gen_row["generation_source"] == "operator_config"
                ambiguous = gen_state == "AMBIGUOUS_HISTORY"
            proxy_obs = [o for o in observations if o["proxy_name"] == name and gen_uid is not None and o["generation_uid"] == gen_uid]
            series_metrics = _build_series_metrics(
                proxy_obs, config, now_ns, window_s, None,
                generation_known, ambiguous, True,
            )
            proxies_out.append({
                "name": name,
                "profile": entry.profile,
                "generation": generation,
                "generation_state": gen_state,
                "metrics_by_series": series_metrics,
                "series": [
                    {
                        "label": label,
                        "source": m["source"],
                        "series": m["series"],
                        "test_url_digest": m["test_url_digest"],
                        "total_observations": m["total_observations"],
                        "successful_observations": m["successful_observations"],
                        "failed_observations": m["failed_observations"],
                        "success_rate": m["success_rate"],
                        "mean_successful_delay_ms": m["mean_successful_delay_ms"],
                        "median_successful_delay_ms": m["median_successful_delay_ms"],
                        "consecutive_successes": m["consecutive_successes"],
                        "consecutive_failures": m["consecutive_failures"],
                        "last_successful_at_ns": m["last_successful_at_ns"],
                        "last_failed_at_ns": m["last_failed_at_ns"],
                        "freshness_s": m["freshness_s"],
                        "actual_coverage_s": m["actual_coverage_s"],
                        "gaps": m["gaps"],
                        "insufficient_evidence": m["insufficient_evidence"],
                        "state": m["state"],
                        "source_label": source_label(m["series"], m["test_url_digest"]),
                    }
                    for label, m in sorted(series_metrics.items())
                ],
            })
        recent = sorted(observations, key=lambda o: (o["observed_at_ns"], o["delay_ms"]), reverse=True)[:limit]
        return {
            "schema_version": 2,
            "tool": "wem",
            "version": TOOL_VERSION,
            "mode": "MONITOR_ONLY",
            "generated_at": iso_utc_ns(now_ns),
            "automatic_changes_allowed": False,
            "outcome": "HISTORY",
            "exit_code": 0,
            "window": window_name,
            "proxy": proxy,
            "proxies": proxies_out,
            "observations": [
                {
                    "proxy_name": o["proxy_name"],
                    "observed_at_ns": o["observed_at_ns"],
                    "observed_at": iso_utc_ns(o["observed_at_ns"]),
                    "delay_ms": o["delay_ms"],
                    "success": bool(o["success"]),
                    "series": o["series"],
                    "source": source_label(o["series"], o["test_url_digest"]),
                    "test_url_digest": o["test_url_digest"],
                }
                for o in recent
            ],
            "warnings": [],
            "errors": [],
        }
    finally:
        close_db(conn)
