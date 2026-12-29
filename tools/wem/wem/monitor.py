"""One-cycle passive monitor orchestration for WEM MVP-2 (MONITOR_ONLY)."""
import hashlib
import json
import os
import time
from datetime import datetime, timezone

from .config import ConfigError, WINDOWS
from .generation import prepare_generation
from .history import (
    WINDOW_SECONDS,
    compute_metrics,
    group_by_series,
    normalize_history,
    observation_key,
    parse_window,
    series_key,
    source_label,
    url_digest,
)
from .http_client import PassiveClient
from .mihomo_mock import MockMihomo
from .models import ApiError, FixtureError, GenerationError, HistoryError, StorageError, TOOL_VERSION
from .redact import redact_text
from .secret import read_secret
from .storage import (
    acquire_lock,
    close_db,
    fetch_existing_delay,
    fetch_latest_group_state,
    fetch_observations,
    fetch_previous_selected,
    insert_api_failure,
    insert_conflict,
    insert_gap_if_new,
    insert_monitor_run,
    insert_observation,
    insert_selected_exit_change,
    open_db,
    prune_retention,
    release_lock,
    update_monitor_run_outcome,
    upsert_group_state,
    write_transaction,
)


def iso_utc_ns(ns):
    if ns is None:
        return None
    seconds, rem = divmod(int(ns), 1000000000)
    dt = datetime.fromtimestamp(seconds, tz=timezone.utc)
    if rem:
        frac = ("%09d" % rem).rstrip("0")
        return dt.strftime("%Y-%m-%dT%H:%M:%S") + "." + frac + "Z"
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_version(value):
    if not isinstance(value, str):
        return ""
    text = value.strip()
    if text[:1] in ("v", "V"):
        text = text[1:]
    return text


def config_fingerprint(config):
    if config.monitor is None or config.storage is None:
        raise ConfigError("CONFIG_SCHEMA_VERSION", "monitor config requires schema v2")
    payload = {
        "instance_id": config.instance_id,
        "mihomo": {
            "mode": config.mihomo.mode,
            "api_base": config.mihomo.api_base,
            "expected_version": config.mihomo.expected_version,
            "api_timeout_ms": config.mihomo.api_timeout_ms,
            "max_response_bytes": config.mihomo.max_response_bytes,
        },
        "monitor": {
            "interval_seconds": config.monitor.interval_seconds,
            "default_window": config.monitor.default_window,
            "short_window": config.monitor.short_window,
            "min_samples": config.monitor.min_samples,
            "stale_after_s": config.monitor.stale_after_s,
            "gap_threshold_s": config.monitor.gap_threshold_s,
            "suspect_success_pct": config.monitor.suspect_success_pct,
            "degraded_success_pct": config.monitor.degraded_success_pct,
            "retention_days": config.monitor.retention_days,
            "exit_group": config.monitor.exit_group,
        },
        "allowlist": [
            {
                "name": e.name,
                "transport": e.transport,
                "path_kind": e.path_kind,
                "profile": e.profile,
                "generation": e.generation,
            }
            for e in config.allowlist
        ],
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


class _MockPassiveTransport:
    def __init__(self, fixture_path):
        self._mock = MockMihomo(fixture_path)
        self.calls = []

    def get_version(self):
        res = self._mock.get_version()
        if not res.ok:
            raise ApiError(res.code or "API_MALFORMED", res.detail or "mock version request failed")
        self.calls.append(("GET", "/version"))
        return res.version

    def get_proxies(self):
        res = self._mock.get_proxies()
        if not res.ok:
            raise ApiError(res.code or "API_MALFORMED", res.detail or "mock proxies request failed")
        self.calls.append(("GET", "/proxies"))
        return res.proxies


def _ensure_state_dirs(config):
    for path in (config.storage.db_path, config.storage.lock_path):
        parent = os.path.dirname(path) or "."
        if not os.path.isdir(parent):
            try:
                os.makedirs(parent, 0o700)
            except OSError:
                raise StorageError("STORAGE_ERROR", "cannot create state directory") from None


def _evaluate_group(proxies_map, group_name):
    if not group_name:
        return None, {
            "group": None,
            "state": "UNKNOWN",
            "reason": "EXIT_GROUP_NOT_CONFIGURED",
            "members_total": 0,
            "members_available": 0,
            "members_evaluated": 0,
            "test_url_digest": None,
        }
    group = proxies_map.get(group_name)
    if type(group) is not dict:
        return {"group": group_name, "selected": None, "fixed": None, "test_url_digest": None}, {
            "group": group_name,
            "state": "UNKNOWN",
            "reason": "GROUP_NOT_FOUND",
            "members_total": 0,
            "members_available": 0,
            "members_evaluated": 0,
            "test_url_digest": None,
        }
    selected = group.get("now") if isinstance(group.get("now"), str) else None
    fixed = group.get("fixed") if isinstance(group.get("fixed"), str) else None
    members_raw = group.get("all")
    members = [m for m in members_raw if isinstance(m, str)] if isinstance(members_raw, list) else []
    test_url = group.get("testUrl") if isinstance(group.get("testUrl"), str) and group.get("testUrl") else None
    test_digest = url_digest(test_url) if test_url else None
    others = [m for m in members if m != selected]

    def _member_available(name):
        snap = proxies_map.get(name)
        if type(snap) is not dict:
            return None
        if test_url and type(snap.get("extra")) is dict and isinstance(snap["extra"].get(test_url), dict):
            state = snap["extra"][test_url]
            alive = state.get("alive")
            hist = state.get("history")
            if type(alive) is not bool or type(hist) is not list or not hist:
                return None
            last = hist[-1]
            delay = last.get("delay") if type(last) is dict else None
            if type(delay) is not int:
                return None
            return bool(alive) and delay > 0
        alive = snap.get("alive")
        hist = snap.get("history")
        if type(alive) is not bool or type(hist) is not list or not hist:
            return None
        last = hist[-1]
        delay = last.get("delay") if type(last) is dict else None
        if type(delay) is not int:
            return None
        return bool(alive) and delay > 0

    evaluations = [_member_available(m) for m in others]
    known = [e for e in evaluations if e is not None]
    available = sum(1 for e in known if e)
    if not others:
        reserve_state, reason = "UNAVAILABLE_OBSERVED", "NO_RESERVE_MEMBERS"
    elif available > 0:
        reserve_state, reason = "AVAILABLE", "RESERVE_MEMBER_AVAILABLE"
    elif known and len(known) == len(others):
        reserve_state, reason = "UNAVAILABLE_OBSERVED", "ALL_RESERVE_MEMBERS_UNAVAILABLE"
    else:
        reserve_state, reason = "UNKNOWN", "RESERVE_EVIDENCE_UNKNOWN"
    selected_exit = {"group": group_name, "selected": selected, "fixed": fixed, "test_url_digest": test_digest}
    reserve = {
        "group": group_name,
        "state": reserve_state,
        "reason": reason,
        "members_total": len(members),
        "members_available": available,
        "members_evaluated": len(known),
        "test_url_digest": test_digest,
    }
    return selected_exit, reserve


def _extract_snapshot(proxies_map, entry):
    result = {
        "name": entry.name,
        "profile": entry.profile,
        "transport": entry.transport,
        "path_kind": entry.path_kind,
        "alive": None,
        "observations": [],
        "reasons": [],
        "error": None,
        "snapshot": None,
    }
    snap = proxies_map.get(entry.name)
    if type(snap) is not dict:
        result["reasons"].append("PROXY_NOT_FOUND")
        result["error"] = "PROXY_NOT_FOUND"
        return result
    if snap.get("name") != entry.name:
        result["reasons"].append("API_MALFORMED")
        result["error"] = "API_MALFORMED"
        return result
    if not isinstance(snap.get("type"), str) or not snap.get("type").strip():
        result["reasons"].append("API_MALFORMED")
        result["error"] = "API_MALFORMED"
        return result
    alive = snap.get("alive")
    result["alive"] = alive if type(alive) is bool else None
    dialer = snap.get("dialer-proxy")
    if dialer is None:
        dialer = ""
    if not isinstance(dialer, str):
        result["reasons"].append("API_MALFORMED")
        result["error"] = "API_MALFORMED"
        return result
    if entry.path_kind == "nested" and not dialer.strip():
        result["reasons"].append("PATH_KIND_MISMATCH")
    if entry.path_kind == "direct" and dialer.strip():
        result["reasons"].append("PATH_KIND_MISMATCH")
    result["snapshot"] = snap
    return result


def _parse_snapshot_observations(entry_result, generation_info):
    snap = entry_result["snapshot"]
    cutoff = generation_info.get("boundary_cutoff_ns")
    observations = []
    try:
        for obs in normalize_history(snap.get("history", []), "main", None):
            if cutoff is not None and obs["observed_at_ns"] < cutoff:
                continue
            observations.append(obs)
        extra = snap.get("extra")
        if extra is not None:
            if type(extra) is not dict:
                raise HistoryError("API_MALFORMED", "proxy extra must be an object")
            for url in sorted([k for k in extra.keys() if isinstance(k, str)]):
                state = extra[url]
                if type(state) is not dict:
                    raise HistoryError("API_MALFORMED", "extra state must be an object")
                digest = url_digest(url)
                for obs in normalize_history(state.get("history", []), "extra", digest):
                    if cutoff is not None and obs["observed_at_ns"] < cutoff:
                        continue
                    observations.append(obs)
    except HistoryError as exc:
        entry_result["reasons"].append("API_MALFORMED")
        entry_result["error"] = "API_MALFORMED"
        return []
    return observations


def _build_series_metrics(observations, config, now_ns, window_s, alive, generation_known, ambiguous, api_available):
    groups = group_by_series(observations)
    result = {}
    for (series, digest), items in sorted(groups.items(), key=lambda kv: (kv[0][0], kv[0][1] or "")):
        metrics = compute_metrics(
            items,
            now_ns,
            window_s,
            config.monitor.gap_threshold_s,
            config.monitor.min_samples,
            config.monitor.stale_after_s,
            config.monitor.suspect_success_pct,
            config.monitor.degraded_success_pct,
            generation_known=generation_known,
            ambiguous=ambiguous,
            api_available=api_available,
            alive=alive if series == "main" else None,
        )
        label = series_key(series, digest)
        entry = dict(metrics)
        entry["label"] = label
        entry["series"] = series
        entry["source"] = source_label(series, digest)
        entry["test_url_digest"] = digest
        result[label] = entry
    return result


def _summarize(proxies):
    states = [p.get("state") for p in proxies]
    total = len(proxies)
    healthy = sum(1 for s in states if s == "HEALTHY")
    suspect = sum(1 for s in states if s == "SUSPECT")
    degraded = sum(1 for s in states if s == "DEGRADED")
    unknown = sum(1 for s in states if s == "UNKNOWN")
    if degraded:
        overall = "DEGRADED"
    elif suspect:
        overall = "SUSPECT"
    elif unknown:
        overall = "UNKNOWN"
    else:
        overall = "HEALTHY"
    affected = degraded + suspect
    common_degradation = total >= 2 and affected >= 2
    return overall, {
        "total": total,
        "healthy": healthy,
        "suspect": suspect,
        "degraded": degraded,
        "unknown": unknown,
        "common_degradation": common_degradation,
    }


def _api_failure_result(config, now_ns, error_code, api_status, generation_overrides=None):
    proxies = []
    for entry in config.allowlist:
        gen_state = "KNOWN_OPERATOR_ASSERTED" if entry.generation else "GENERATION_UNKNOWN"
        proxies.append({
            "name": entry.name,
            "profile": entry.profile,
            "transport": entry.transport,
            "path_kind": entry.path_kind,
            "generation": entry.generation,
            "generation_state": gen_state,
            "generation_changed": False,
            "alive": None,
            "state": "UNKNOWN",
            "reason_codes": ["API_UNAVAILABLE", error_code],
            "source": "mihomo_history.main",
            "metrics": None,
            "metrics_by_series": {},
            "freshness_s": None,
            "gaps": 0,
            "error": error_code,
        })
    overall, degradation = _summarize(proxies)
    return {
        "schema_version": 2,
        "tool": "wem",
        "version": TOOL_VERSION,
        "mode": "MONITOR_ONLY",
        "generated_at": iso_utc_ns(now_ns),
        "automatic_changes_allowed": False,
        "outcome": "API_ERROR",
        "exit_code": 4,
        "api": {"status": api_status, "version": None, "error_code": error_code},
        "window": config.monitor.default_window,
        "short_window": config.monitor.short_window,
        "proxies": proxies,
        "selected_exit": None,
        "reserve": {
            "group": config.monitor.exit_group,
            "state": "UNKNOWN",
            "reason": "API_UNAVAILABLE",
            "members_total": 0,
            "members_available": 0,
            "members_evaluated": 0,
            "test_url_digest": None,
        } if config.monitor.exit_group else None,
        "overall_state": overall,
        "degradation_summary": degradation,
        "warnings": [],
        "errors": [{"code": error_code, "message": "Mihomo API request failed"}],
    }


def run_monitor_once(config, live=False, mock_fixture=None, db_override=None, now_ns=None):
    if config.schema_version != 2 or config.monitor is None or config.storage is None:
        raise ConfigError("CONFIG_SCHEMA_VERSION", "monitor command requires schema version 2")
    if live and mock_fixture:
        raise ConfigError("CONFIG_MODE_CONFLICT", "live and mock-fixture modes are mutually exclusive")
    if not live and not mock_fixture:
        raise ConfigError("LIVE_MODE_REQUIRED", "monitor once requires --live or --mock-fixture")
    if live and config.mihomo.mode != "passive":
        raise ConfigError("CONFIG_MODE_CONFLICT", "live mode requires mihomo.mode=passive")
    if (not live) and config.mihomo.mode != "mock":
        raise ConfigError("CONFIG_MODE_CONFLICT", "mock-fixture mode requires mihomo.mode=mock")
    if now_ns is None:
        now_ns = time.time_ns()
    now_ns = int(now_ns)
    _ensure_state_dirs(config)
    lock_fd = acquire_lock(config.storage.lock_path)
    if lock_fd is None:
        return {
            "schema_version": 2,
            "tool": "wem",
            "version": TOOL_VERSION,
            "mode": "MONITOR_ONLY",
            "generated_at": iso_utc_ns(now_ns),
            "automatic_changes_allowed": False,
            "outcome": "SKIPPED_OVERLAP",
            "exit_code": 0,
            "api": {"status": "UNKNOWN", "version": None, "error_code": None},
            "window": config.monitor.default_window,
            "short_window": config.monitor.short_window,
            "proxies": [],
            "selected_exit": None,
            "reserve": None,
            "overall_state": "UNKNOWN",
            "degradation_summary": {"total": 0, "healthy": 0, "suspect": 0, "degraded": 0, "unknown": 0, "common_degradation": False},
            "warnings": [{"code": "SKIPPED_OVERLAP", "message": "another monitor run holds the lock"}],
            "errors": [],
        }
    conn = None
    try:
        db_path = db_override if db_override else config.storage.db_path
        conn = open_db(db_path, readonly=False, create_parent=True)
        fingerprint = config_fingerprint(config)
        if live:
            secret = read_secret(config.mihomo.secret_ref_type, config.mihomo.secret_ref_path)
            client = PassiveClient(config.mihomo.api_base, config.mihomo.api_timeout_ms,
                                   config.mihomo.max_response_bytes, secret)
        else:
            client = _MockPassiveTransport(mock_fixture)
        # API calls are done before the write transaction (bounded, no DB lock held).
        api_error = None
        mihomo_version = None
        proxies_map = None
        endpoint = "version"
        try:
            mihomo_version = client.get_version()
            if normalize_version(mihomo_version) != normalize_version(config.mihomo.expected_version):
                raise ApiError("API_VERSION_INCOMPATIBLE", "Mihomo API version does not match expected version")
            endpoint = "proxies"
            proxies_map = client.get_proxies()
        except ApiError as exc:
            api_error = exc
        except FixtureError:
            raise
        if api_error is not None:
            api_status = "UNAVAILABLE" if api_error.code in ("API_UNAVAILABLE", "API_TIMEOUT", "API_TRANSPORT_ERROR", "API_RATE_LIMITED", "API_INTERNAL_ERROR") else "ERROR"
            with write_transaction(conn):
                run_id = insert_monitor_run(
                    conn, now_ns, now_ns, "API_ERROR", api_status, mihomo_version,
                    api_error.code, redact_text(api_error.message or api_error.code), 0, 0, fingerprint,
                )
                insert_api_failure(conn, run_id, now_ns, endpoint, api_error.http_status,
                                   api_error.code, redact_text(api_error.message or api_error.code))
                # endpoint is captured at the failing request stage above.
                prune_retention(conn, now_ns, config.monitor.retention_days)
            result = _api_failure_result(config, now_ns, api_error.code, api_status)
            result["api"]["version"] = mihomo_version
            if live:
                result["api_calls"] = client.calls
            return result

        # Evaluate group state from the passive snapshot before writing.
        selected_exit, reserve = _evaluate_group(proxies_map, config.monitor.exit_group)

        with write_transaction(conn):
            run_id = insert_monitor_run(
                conn, now_ns, now_ns, "OK", "AVAILABLE", mihomo_version,
                None, None, 0, 0, fingerprint,
            )
            proxy_results = []
            total_seen = 0
            total_new = 0
            for entry in config.allowlist:
                extracted = _extract_snapshot(proxies_map, entry)
                generation_info = prepare_generation(conn, config.instance_id, entry, now_ns)
                entry_obs = []
                if extracted["error"] is None:
                    entry_obs = _parse_snapshot_observations(extracted, generation_info)
                    total_seen += len(entry_obs)
                gen_key = generation_info["generation_id"] if generation_info["generation_source"] == "operator_config" else None
                new_for_proxy = 0
                if entry_obs:
                    # Group new snapshot entries by series to handle gaps and dedup.
                    grouped = group_by_series(entry_obs)
                    for (series, digest), items in grouped.items():
                        sorted_items = sorted(items, key=lambda o: (o["observed_at_ns"], o["delay_ms"]))
                        prev_row = conn.execute(
                            "SELECT MAX(observed_at_ns) FROM observations WHERE instance_id=? AND proxy_name=? "
                            "AND generation_uid=? AND series=? AND test_url_digest IS ?",
                            (config.instance_id, entry.name, generation_info["generation_uid"], series, digest),
                        ).fetchone()
                        previous_max = prev_row[0] if prev_row is not None else None
                        for obs in sorted_items:
                            key = observation_key(
                                config.instance_id, entry.name, gen_key, obs["observed_at_ns"],
                                obs["series"], obs["test_url_digest"],
                            )
                            existing = fetch_existing_delay(conn, key)
                            if existing is None:
                                insert_observation(
                                    conn, key, run_id, generation_info["generation_uid"], config.instance_id,
                                    entry.name, obs["observed_at_ns"], obs["delay_ms"], obs["success"],
                                    obs["series"], obs["test_url_digest"],
                                )
                                new_for_proxy += 1
                            elif existing != obs["delay_ms"]:
                                insert_conflict(conn, key, run_id, existing, obs["delay_ms"], now_ns)
                        # Gaps against previous stored max and inside new ordered entries.
                        prev_ts = previous_max
                        for obs in sorted_items:
                            ts = obs["observed_at_ns"]
                            if prev_ts is not None and ts - prev_ts > config.monitor.gap_threshold_s * 1000000000:
                                insert_gap_if_new(
                                    conn, config.instance_id, entry.name, generation_info["generation_uid"],
                                    run_id, prev_ts, ts, now_ns, "OBSERVATION_GAP",
                                )
                            if prev_ts is None or ts > prev_ts:
                                prev_ts = ts
                        if previous_max is not None and new_for_proxy == 0 and (
                            now_ns - previous_max > config.monitor.gap_threshold_s * 1000000000
                        ):
                            existing_gap = conn.execute(
                                "SELECT gap_id FROM observation_gaps WHERE instance_id=? AND proxy_name=? "
                                "AND generation_uid=? AND gap_start_ns=? AND reason='NO_NEW_OBSERVATIONS' ORDER BY gap_id DESC LIMIT 1",
                                (config.instance_id, entry.name, generation_info["generation_uid"], previous_max),
                            ).fetchone()
                            if existing_gap is None:
                                insert_gap_if_new(
                                    conn, config.instance_id, entry.name, generation_info["generation_uid"],
                                    run_id, previous_max, now_ns, now_ns, "NO_NEW_OBSERVATIONS",
                                )
                            else:
                                conn.execute(
                                    "UPDATE observation_gaps SET gap_end_ns=?, detected_at_ns=?, run_id=? WHERE gap_id=?",
                                    (now_ns, now_ns, run_id, existing_gap[0]),
                                )
                # Trailing no-new-observations gap also when the snapshot is empty/restarted.
                if new_for_proxy == 0:
                    prev_any = conn.execute(
                        "SELECT MAX(observed_at_ns) FROM observations WHERE instance_id=? AND proxy_name=? "
                        "AND generation_uid=?",
                        (config.instance_id, entry.name, generation_info["generation_uid"]),
                    ).fetchone()
                    previous_any = prev_any[0] if prev_any is not None else None
                    if previous_any is not None and (
                        now_ns - previous_any > config.monitor.gap_threshold_s * 1000000000
                    ):
                        existing_gap = conn.execute(
                            "SELECT gap_id FROM observation_gaps WHERE instance_id=? AND proxy_name=? "
                            "AND generation_uid=? AND gap_start_ns=? AND reason='NO_NEW_OBSERVATIONS' "
                            "ORDER BY gap_id DESC LIMIT 1",
                            (config.instance_id, entry.name, generation_info["generation_uid"], previous_any),
                        ).fetchone()
                        if existing_gap is None:
                            insert_gap_if_new(
                                conn, config.instance_id, entry.name, generation_info["generation_uid"],
                                run_id, previous_any, now_ns, now_ns, "NO_NEW_OBSERVATIONS",
                            )
                        else:
                            conn.execute(
                                "UPDATE observation_gaps SET gap_end_ns=?, detected_at_ns=?, run_id=? WHERE gap_id=?",
                                (now_ns, now_ns, run_id, existing_gap[0]),
                            )
                total_new += new_for_proxy
                proxy_results.append({
                    "entry": entry,
                    "extracted": extracted,
                    "generation_info": generation_info,
                    "new_count": new_for_proxy,
                })
            # Group state persistence (selection changes and reserve state).
            group_name = config.monitor.exit_group
            if group_name:
                prev_selected = fetch_previous_selected(conn, group_name)
                selected_now = selected_exit.get("selected") if selected_exit else None
                if prev_selected is not None and selected_now is not None and prev_selected != selected_now:
                    insert_selected_exit_change(conn, run_id, group_name, prev_selected, selected_now, now_ns)
                upsert_group_state(
                    conn, run_id, group_name, selected_now,
                    selected_exit.get("fixed") if selected_exit else None,
                    selected_exit.get("test_url_digest") if selected_exit else None,
                    reserve["state"], reserve["members_total"], reserve["members_available"], now_ns,
                )
            prune_retention(conn, now_ns, config.monitor.retention_days)

            # Compute per-proxy metrics from stored observations (current generation only).
            window_name = config.monitor.default_window
            window_s = WINDOW_SECONDS[window_name]
            max_window_s = max(window_s, WINDOW_SECONDS[config.monitor.short_window])
            all_obs = fetch_observations(conn, config.instance_id, since_ns=now_ns - max_window_s * 1000000000, until_ns=now_ns)
            by_proxy = {}
            for obs in all_obs:
                by_proxy.setdefault(obs["proxy_name"], []).append(obs)
            final_proxies = []
            for item in proxy_results:
                entry = item["entry"]
                extracted = item["extracted"]
                generation_info = item["generation_info"]
                proxy_obs = [o for o in by_proxy.get(entry.name, []) if o["generation_uid"] == generation_info["generation_uid"]]
                generation_known = generation_info["generation_source"] == "operator_config"
                ambiguous = generation_info["generation_state"] == "AMBIGUOUS_HISTORY"
                series_metrics = _build_series_metrics(
                    proxy_obs, config, now_ns, window_s, extracted["alive"],
                    generation_known, ambiguous, True,
                )
                primary = series_metrics.get("main")
                if primary is None and series_metrics:
                    primary = series_metrics[sorted(series_metrics.keys())[0]]
                reasons = list(extracted["reasons"])
                if extracted["error"]:
                    state = "UNKNOWN"
                    if extracted["error"] not in reasons:
                        reasons.append(extracted["error"])
                elif primary is None:
                    state = "UNKNOWN"
                    if "NO_OBSERVATIONS" not in reasons:
                        reasons.append("NO_OBSERVATIONS")
                else:
                    state = primary["state"]
                    for code in primary["reason_codes"]:
                        if code not in reasons:
                            reasons.append(code)
                if not generation_known and "GENERATION_UNKNOWN" not in reasons:
                    reasons.append("GENERATION_UNKNOWN")
                if ambiguous and "AMBIGUOUS_HISTORY" not in reasons:
                    reasons.append("AMBIGUOUS_HISTORY")
                final_proxies.append({
                    "name": entry.name,
                    "profile": entry.profile,
                    "transport": entry.transport,
                    "path_kind": entry.path_kind,
                    "generation": generation_info["generation_id"],
                    "generation_state": generation_info["generation_state"],
                    "generation_changed": generation_info["changed"],
                    "alive": extracted["alive"],
                    "state": state,
                    "reason_codes": reasons,
                    "source": primary["source"] if primary else "mihomo_history.main",
                    "metrics": primary,
                    "metrics_by_series": series_metrics,
                    "freshness_s": primary["freshness_s"] if primary else None,
                    "gaps": primary["gap_count"] if primary else 0,
                    "error": extracted["error"],
                })
            overall, degradation = _summarize(final_proxies)
            outcome = "OK" if all(p["state"] == "HEALTHY" for p in final_proxies) else "DEGRADED_DETECTED"
            update_monitor_run_outcome(conn, run_id, outcome, "AVAILABLE", now_ns, total_seen, total_new)
        exit_code = 0 if overall == "HEALTHY" else 3
        result = {
            "schema_version": 2,
            "tool": "wem",
            "version": TOOL_VERSION,
            "mode": "MONITOR_ONLY",
            "generated_at": iso_utc_ns(now_ns),
            "automatic_changes_allowed": False,
            "outcome": outcome,
            "exit_code": exit_code,
            "run_id": run_id,
            "api": {"status": "AVAILABLE", "version": mihomo_version, "error_code": None},
            "window": window_name,
            "short_window": config.monitor.short_window,
            "proxies": final_proxies,
            "selected_exit": selected_exit,
            "reserve": reserve,
            "overall_state": overall,
            "degradation_summary": degradation,
            "warnings": [],
            "errors": [],
            "observations_seen": total_seen,
            "observations_new": total_new,
        }
        if live:
            result["api_calls"] = client.calls
        return result
    except GenerationError as exc:
        raise ConfigError(exc.code, exc.message) from None
    finally:
        close_db(conn)
        release_lock(lock_fd)
