"""WEM MVP-3 DRY_RUN maintenance decision engine, active diagnostics and planner."""
import hashlib
import ipaddress
import json
import os
import time

from .config import ConfigError
from .history import WINDOW_SECONDS, compute_metrics
from .models import ScoutError, StorageError, TOOL_VERSION
from .monitor import iso_utc_ns
from .scout_runner import (
    candidate_id_for,
    run_scout_discover,
    run_verification_batch,
    split_target,
    validate_executable,
)
from .storage import (
    acquire_lock,
    close_db,
    fetch_candidates,
    fetch_generations,
    fetch_latest_run,
    fetch_maintenance_state,
    fetch_observations,
    insert_active_verification,
    insert_maintenance_run,
    open_db,
    prune_retention,
    release_lock,
    upsert_candidate,
    upsert_maintenance_state,
    write_transaction,
)

SEC = 1000000000
OBSERVATION_ONLY_REASONS = {
    "DIRECT-AWG": "DIRECT_AWG_REQUIRES_QUALIFICATION",
    "DIALER-WG": "NESTED_PATH_OBSERVATION_ONLY",
}


def _canonical_endpoint(server, port):
    if not isinstance(server, str) or not server or type(port) is not int:
        return None
    try:
        ip = ipaddress.ip_address(server)
    except ValueError:
        return None
    if port < 1 or port > 65535:
        return None
    if ip.version == 6:
        return "[%s]:%d" % (ip.compressed, port)
    return "%s:%d" % (ip.compressed, port)


def effective_active_endpoint(conn, config, entry):
    """Current endpoint used for active confirmation (M4-03 orchestration continuity).

    After a committed replacement the operator config `active_endpoint` is stale.
    The durable transaction journal is authoritative for the last committed or
    rolled-back endpoint; without a transaction the configured value is used.
    """
    default = getattr(entry, "active_endpoint", None)
    try:
        row = conn.execute(
            "SELECT stage, old_server, old_port, new_server, new_port FROM maintenance_transactions "
            "WHERE instance_id=? AND proxy_name=? AND stage IN ('COMMITTED','ROLLED_BACK') "
            "AND outcome IS NOT 'DRY_RUN' ORDER BY transaction_id DESC LIMIT 1",
            (config.instance_id, entry.name)).fetchone()
    except Exception:
        return default
    if row is None:
        return default
    try:
        if row["stage"] == "COMMITTED":
            server, port = row["new_server"], row["new_port"]
        else:
            server, port = row["old_server"], row["old_port"]
    except (KeyError, IndexError, TypeError):
        server, port = None, None
    canonical = _canonical_endpoint(server, port)
    return canonical or default


def _bounded_timeout(scout_timeout_s, deadline, attempts=1):
    """Per-attempt timeout fitting the remaining wall-clock cycle budget (or None)."""
    if deadline is None:
        return int(scout_timeout_s)
    remaining = deadline - time.monotonic()
    if remaining <= 2:
        return None
    per_attempt = int((remaining - 1) / max(1, int(attempts)))
    if per_attempt < 1:
        per_attempt = 1
    return max(1, min(int(scout_timeout_s), per_attempt))


def _fp(config):
    payload = json.dumps([
        config.instance_id,
        config.monitor.default_window if config.monitor else None,
        config.monitor.min_samples if config.monitor else None,
        config.monitor.suspect_success_pct if config.monitor else None,
        config.monitor.degraded_success_pct if config.monitor else None,
        getattr(config.maintenance, "mode", None),
    ], sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:24]


def _passive_states(conn, config, now_ns):
    latest = fetch_latest_run(conn)
    api_available = latest is not None and latest.get("api_status") == "AVAILABLE"
    server_error = None if latest is None else latest.get("error_code")
    window_s = WINDOW_SECONDS[config.monitor.default_window]
    result = []
    for entry in config.allowlist:
        gens = fetch_generations(conn, config.instance_id, entry.name, active_only=True)
        row = gens[0] if gens else None
        if row is not None:
            gen_uid = row["generation_uid"]
            gen_known = row["generation_source"] == "operator_config" and bool(row["generation_id"])
            ambiguous = (not gen_known) and bool(row["generation_id"])
        else:
            gen_uid, gen_known, ambiguous = None, False, False
        obs = fetch_observations(conn, config.instance_id, entry.name,
                                 since_ns=now_ns - window_s * SEC, until_ns=now_ns)
        if gen_uid is not None:
            obs = [o for o in obs if o["generation_uid"] == gen_uid]
        else:
            obs = []
        metrics = compute_metrics(
            obs, now_ns, window_s, config.monitor.gap_threshold_s, config.monitor.min_samples,
            config.monitor.stale_after_s, config.monitor.suspect_success_pct,
            config.monitor.degraded_success_pct, generation_known=gen_known,
            ambiguous=ambiguous, api_available=api_available, alive=None,
        )
        result.append({
            "entry": entry, "health_state": metrics["state"], "reason_codes": list(metrics["reason_codes"]),
            "generation_uid": gen_uid, "generation_known": gen_known, "ambiguous": ambiguous,
            "api_available": api_available, "api_error_code": server_error, "metrics": metrics,
            "effective_active_endpoint": effective_active_endpoint(conn, config, entry),
        })
    return result


def _copy_prev(prev, now_ns):
    return {
        "state": prev["state"] if prev else "MONITORING",
        "state_since_ns": prev["state_since_ns"] if prev else now_ns,
        "failure_start_ns": prev["failure_start_ns"] if prev else None,
        "failure_windows": prev["failure_windows"] if prev else 0,
        "recovery_start_ns": prev["recovery_start_ns"] if prev else None,
        "recovery_successes": prev["recovery_successes"] if prev else 0,
        "cooldown_until_ns": prev["cooldown_until_ns"] if prev else None,
    }


def _transition(prev, snap, mcfg, now_ns, common_guard):
    """Pure pre-evaluation. Returns (state_dict, need_verify_current, need_plan)."""
    d = _copy_prev(prev, now_ns)
    prev_state = prev["state"] if prev else None
    entry = snap["entry"]
    health = snap["health_state"]
    reasons = list(snap["reason_codes"])

    if entry.profile in OBSERVATION_ONLY_REASONS:
        d.update({"state": "UNKNOWN", "failure_start_ns": None, "failure_windows": 0,
                  "recovery_start_ns": None, "recovery_successes": 0, "cooldown_until_ns": None})
        d["state_since_ns"] = prev["state_since_ns"] if prev and prev_state == "UNKNOWN" else now_ns
        d["reasons"] = [OBSERVATION_ONLY_REASONS[entry.profile]]
        return d, False, False

    if prev_state == "COOLDOWN" and d["cooldown_until_ns"] and now_ns < d["cooldown_until_ns"]:
        d["state"] = "COOLDOWN"
        d["reasons"] = ["COOLDOWN_ACTIVE"]
        return d, False, False

    if prev_state == "COOLDOWN" and d["cooldown_until_ns"] and now_ns >= d["cooldown_until_ns"]:
        d["cooldown_until_ns"] = None
        d["failure_start_ns"] = None
        d["failure_windows"] = 0
        d["recovery_start_ns"] = None
        d["recovery_successes"] = 0
        prev_state = "MONITORING"

    def set_state(state, new_reasons, **kw):
        if state != d["state"]:
            d["state_since_ns"] = now_ns
        d["state"] = state
        d["reasons"] = list(new_reasons)
        d.update(kw)
        return d

    if health == "UNKNOWN":
        return set_state("UNKNOWN", reasons or ["UNKNOWN_EVIDENCE"], failure_start_ns=None,
                         failure_windows=0, recovery_start_ns=None, recovery_successes=0), False, False

    if common_guard and health == "DEGRADED":
        return set_state("MONITORING", ["COMMON_FAILURE_GUARD"], failure_start_ns=None,
                         failure_windows=0, recovery_start_ns=None, recovery_successes=0), False, False

    if health == "HEALTHY":
        if prev_state == "FAILURE_CONFIRMED":
            return set_state("RECOVERING", ["RECOVERY_SIGNAL"], failure_start_ns=None,
                             failure_windows=0, recovery_start_ns=now_ns, recovery_successes=1,
                             cooldown_until_ns=None), False, False
        if prev_state == "RECOVERING":
            start = d["recovery_start_ns"] if d["recovery_start_ns"] is not None else now_ns
            successes = d["recovery_successes"] + 1
            if now_ns - start >= mcfg.recovery_stable_duration_s * SEC and successes >= mcfg.recovery_min_successes:
                return set_state("COOLDOWN", ["RECOVERY_HYSTERESIS_MET"], recovery_start_ns=None,
                                 recovery_successes=0, cooldown_until_ns=now_ns + mcfg.cooldown_s * SEC), False, False
            return set_state("RECOVERING", ["RECOVERING_HYSTERESIS"], recovery_start_ns=start,
                             recovery_successes=successes), False, False
        return set_state("MONITORING", ["HEALTHY_MONITORING", "HEALTHY_NO_LATENCY_REPLACEMENT"],
                         failure_start_ns=None, failure_windows=0, recovery_start_ns=None,
                         recovery_successes=0, cooldown_until_ns=None), False, False

    if health == "SUSPECT":
        if prev_state == "FAILURE_CONFIRMED":
            return set_state("FAILURE_CONFIRMED", ["FAILURE_CONFIRMED_NON_DEGRADED"]), False, True
        if prev_state == "RECOVERING":
            return set_state("RECOVERING", ["RECOVERY_NOT_STABLE"], recovery_successes=0), False, False
        return set_state("MONITORING", ["SUSPECT_MONITORING"], failure_start_ns=None,
                         failure_windows=0, recovery_start_ns=None, recovery_successes=0), False, False

    # DEGRADED
    if prev_state == "FAILURE_CONFIRMED":
        return set_state("FAILURE_CONFIRMED", ["FAILURE_CONFIRMED"]), False, True
    if prev_state == "RECOVERING":
        return set_state("RECOVERING", ["RECOVERING_RECHECK"]), True, False
    start = d["failure_start_ns"] if d["failure_start_ns"] is not None and prev_state != "COOLDOWN" else now_ns
    windows = (d["failure_windows"] + 1) if prev_state != "COOLDOWN" else 1
    sustained = (now_ns - start >= mcfg.sustained_failure_min_duration_s * SEC and
                 windows >= mcfg.sustained_failure_min_windows)
    if sustained:
        return set_state("MONITORING", ["SUSTAINED_DEGRADATION_CONFIRMING"],
                         failure_start_ns=start, failure_windows=windows), True, False
    return set_state("MONITORING", ["SUSTAINED_DEGRADATION_PENDING"],
                     failure_start_ns=start, failure_windows=windows), False, False


def _candidate_from_row(row, now_ns):
    c = dict(row)
    reasons = []
    try:
        reasons = json.loads(c.get("reasons_json") or "[]")
    except Exception:
        reasons = []
    if c.get("fresh_until_ns", 0) < now_ns:
        c["suitability"] = "STALE"
        if "STALE_CANDIDATE" not in reasons:
            reasons.append("STALE_CANDIDATE")
    elif c.get("suitability") not in ("SUITABLE", "REJECTED", "STALE"):
        c["suitability"] = "REJECTED"
    c["reasons"] = reasons
    c["reasons_json"] = json.dumps(reasons, sort_keys=True)
    return c


def current_endpoint_canonical(snap):
    value = snap.get("effective_active_endpoint") or getattr(snap["entry"], "active_endpoint", None)
    if not isinstance(value, str):
        return None
    try:
        return split_target(value)[2]
    except ScoutError:
        return None


def _candidate_endpoint_canonical(candidate):
    endpoint = candidate.get("endpoint")
    if not isinstance(endpoint, str):
        return None
    try:
        return split_target(endpoint)[2]
    except ScoutError:
        return None


def reject_current_endpoint_candidates(candidates_map, current_canonical, now_ns):
    """Reject cached/current candidates using canonical IP+port identity."""
    if not current_canonical:
        return []
    rejected = []
    for cid, c in candidates_map.items():
        if _candidate_endpoint_canonical(c) != current_canonical:
            continue
        reasons = list(c.get("reasons") or [])
        if "CURRENT_ENDPOINT" not in reasons:
            reasons.append("CURRENT_ENDPOINT")
        c["reasons"] = reasons
        c["reasons_json"] = json.dumps(reasons, sort_keys=True)
        c["suitability"] = "REJECTED"
        c["qualification"] = "SCOUT_CANDIDATE"
        c["updated_at_ns"] = now_ns
        rejected.append(cid)
    return rejected


def rank_suitable_candidates(candidates_map, entry, repeats, current_canonical=None):
    """Shared candidate ranking used by maintenance and isolated qualification."""
    out = []
    for c in candidates_map.values():
        if c.get("suitability") != "SUITABLE":
            continue
        if current_canonical and _candidate_endpoint_canonical(c) == current_canonical:
            continue
        if c.get("qualification") != "TUNNEL_VERIFIED":
            continue
        if c.get("verification_attempts", 0) != repeats or c.get("verification_successes", 0) != repeats:
            continue
        if c.get("profile") != entry.profile or c.get("transport") != entry.transport or c.get("path_kind") != entry.path_kind:
            continue
        out.append(c)
    out.sort(key=lambda c: (-c["verification_successes"], -(c.get("last_verified_ns") or 0), c["candidate_id"]))
    return out


def _plan_for_failure(config, mcfg, exe, snap, candidates_map, now_ns, deadline=None):
    """Discovery after confirmation, candidate repeated verification, DRY_RUN plan."""
    entry = snap["entry"]
    active_records = []
    plan_reasons = []
    discovery_error = None
    incompatible = False
    if snap["health_state"] == "HEALTHY":
        return {"status": "BLOCKED", "plan_apply_allowed": False, "automatic_changes_allowed": False,
                "reason_codes": ["HEALTHY_NO_LATENCY_REPLACEMENT"]}, active_records
    current_canonical = current_endpoint_canonical(snap)
    if current_canonical is None:
        return {"status": "BLOCKED", "plan_apply_allowed": False, "automatic_changes_allowed": False,
                "reason_codes": ["CURRENT_ENDPOINT_UNKNOWN"], "candidate_id": None}, active_records
    if reject_current_endpoint_candidates(candidates_map, current_canonical, now_ns):
        if "CURRENT_ENDPOINT" not in plan_reasons:
            plan_reasons.append("CURRENT_ENDPOINT")
    discover_timeout = _bounded_timeout(
        mcfg.scout_timeout_s, deadline, attempts=1 + max(0, min(3, int(mcfg.scout_retries))))
    if discover_timeout is None:
        return {"status": "NO_SUITABLE_CANDIDATE", "plan_apply_allowed": False,
                "automatic_changes_allowed": False,
                "reason_codes": ["NO_SUITABLE_CANDIDATE", "CYCLE_TIME_BUDGET_EXHAUSTED"],
                "candidate_id": None}, active_records
    try:
        discovered = run_scout_discover(
            exe, discover_timeout, mcfg.scout_max_stdout_bytes, mcfg.scout_max_stderr_bytes,
            mcfg.scout_max_candidates, retries=mcfg.scout_retries,
            request_timeout_s=getattr(mcfg, "scout_request_timeout_s", 2),
            account_file=getattr(mcfg, "scout_account_file", None),
            stream_json=getattr(mcfg, "scout_stream_json", False),
        )
    except ScoutError as exc:
        return {"status": "BLOCKED", "plan_apply_allowed": False, "automatic_changes_allowed": False,
                "reason_codes": [exc.code], "candidate_id": None}, active_records
    proto = discovered.get("proto", "wg")
    if proto != "wg":
        incompatible = True
        plan_reasons.append("TRANSPORT_INCOMPATIBLE")
    new_raw = []
    if not incompatible:
        for ep in discovered.get("working", []):
            if ep.get("torn") is True:
                continue
            canonical = ep.get("canonical_endpoint")
            if not canonical:
                continue
            cid = candidate_id_for(config.instance_id, entry.profile, entry.transport, entry.path_kind, "wg", canonical)
            if canonical == current_canonical:
                # Exclude before verification/plan; persist an explicit rejection.
                if cid not in candidates_map:
                    candidates_map[cid] = {
                        "candidate_id": cid, "instance_id": config.instance_id, "profile": entry.profile,
                        "transport": entry.transport, "path_kind": entry.path_kind, "proto": "wg", "source": "scout",
                        "first_seen_ns": now_ns, "last_seen_ns": now_ns, "fresh_until_ns": now_ns + mcfg.candidate_ttl_s * SEC,
                        "last_verified_ns": None, "verification_attempts": 0, "verification_successes": 0,
                        "verification_failures": 0, "qualification": "SCOUT_CANDIDATE", "suitability": "REJECTED",
                        "reasons": ["CURRENT_ENDPOINT"], "reasons_json": json.dumps(["CURRENT_ENDPOINT"], sort_keys=True),
                        "generation_ref": snap["generation_uid"], "updated_at_ns": now_ns, "endpoint": canonical,
                    }
                if "CURRENT_ENDPOINT" not in plan_reasons:
                    plan_reasons.append("CURRENT_ENDPOINT")
                continue
            new_raw.append((cid, canonical, ep))
    existing_ids = set(c["candidate_id"] for c in candidates_map.values())
    for cid, canonical, ep in new_raw:
        if cid in existing_ids:
            continue
        per_timeout = _bounded_timeout(
            mcfg.scout_timeout_s, deadline, attempts=mcfg.active_failure_repeats)
        if per_timeout is None:
            if "CYCLE_TIME_BUDGET_EXHAUSTED" not in plan_reasons:
                plan_reasons.append("CYCLE_TIME_BUDGET_EXHAUSTED")
            break
        try:
            target_ip, target_port, canonical_target = split_target(canonical)
            ver = run_verification_batch(
                exe, target_ip, target_port, canonical_target, mcfg.active_failure_repeats,
                per_timeout, mcfg.scout_max_stdout_bytes, mcfg.scout_max_stderr_bytes,
                request_timeout_s=getattr(mcfg, "scout_request_timeout_s", 2),
                account_file=getattr(mcfg, "scout_account_file", None),
                stream_json=getattr(mcfg, "scout_stream_json", False),
            )
        except ScoutError as exc:
            ver = {"available": False, "attempts_total": mcfg.active_failure_repeats,
                   "attempts_success": 0, "attempts_done": 0, "error_code": exc.code}
        available = ver["available"]
        successes = ver["attempts_success"]
        attempts = ver["attempts_total"]
        if not available:
            qual, suit, reasons = "SCOUT_CANDIDATE", "REJECTED", [ver["error_code"]]
        elif attempts > 0 and successes == attempts:
            qual, suit, reasons = "TUNNEL_VERIFIED", "SUITABLE", ["REPEATED_TUNNEL_VERIFICATION_PASSED"]
        else:
            qual, suit, reasons = "SCOUT_CANDIDATE", "REJECTED", ["TUNNEL_VERIFICATION_FAILED"]
        active_records.append({
            "proxy_name": None, "candidate_id": cid, "generation_uid": snap["generation_uid"],
            "observed_at_ns": now_ns, "source": "maintenance.active.candidate", "check_kind": "candidate",
            "profile": entry.profile, "attempts_total": attempts, "attempts_success": successes,
            "success": 1 if available and attempts > 0 and successes == attempts else 0,
            "reason_code": reasons[0], "detail_redacted": reasons[0],
        })
        candidates_map[cid] = {
            "candidate_id": cid, "instance_id": config.instance_id, "profile": entry.profile,
            "transport": entry.transport, "path_kind": entry.path_kind, "proto": "wg", "source": "scout",
            "first_seen_ns": now_ns, "last_seen_ns": now_ns, "fresh_until_ns": now_ns + mcfg.candidate_ttl_s * SEC,
            "last_verified_ns": now_ns, "verification_attempts": attempts, "verification_successes": successes,
            "verification_failures": attempts - successes if available else 0,
            "qualification": qual, "suitability": suit, "reasons": reasons,
            "reasons_json": json.dumps(reasons, sort_keys=True), "generation_ref": snap["generation_uid"],
            "updated_at_ns": now_ns, "endpoint": canonical,
        }
    # Update freshness/stale status for all existing candidates.
    for c in candidates_map.values():
        if c.get("fresh_until_ns", 0) < now_ns:
            c["suitability"] = "STALE"
            rs = list(c.get("reasons") or [])
            if "STALE_CANDIDATE" not in rs:
                rs.append("STALE_CANDIDATE")
            c["reasons"] = rs
            c["reasons_json"] = json.dumps(rs, sort_keys=True)
        if c.get("fresh_until_ns", 0) < now_ns and "STALE_CANDIDATE" not in plan_reasons:
            plan_reasons.append("STALE_CANDIDATE")
        for r in c.get("reasons") or []:
            if r in ("TRANSPORT_INCOMPATIBLE", "STALE_CANDIDATE") and r not in plan_reasons:
                plan_reasons.append(r)
    reject_current_endpoint_candidates(candidates_map, current_canonical, now_ns)
    suitable = rank_suitable_candidates(candidates_map, entry, mcfg.active_failure_repeats, current_canonical)
    if incompatible:
        return {"status": "NO_SUITABLE_CANDIDATE", "plan_apply_allowed": False,
                "automatic_changes_allowed": False, "reason_codes": ["TRANSPORT_INCOMPATIBLE"],
                "candidate_id": None}, active_records
    if not suitable:
        reasons = ["NO_SUITABLE_CANDIDATE"] + [r for r in plan_reasons if r != "NO_SUITABLE_CANDIDATE"]
        return {"status": "NO_SUITABLE_CANDIDATE", "plan_apply_allowed": False,
                "automatic_changes_allowed": False, "reason_codes": reasons,
                "candidate_id": None}, active_records
    chosen = suitable[0]
    return {
        "status": "PLAN_READY", "mode": "DRY_RUN", "plan_apply_allowed": False,
        "automatic_changes_allowed": False, "candidate_id": chosen["candidate_id"],
        "qualification": chosen["qualification"], "suitability": chosen["suitability"],
        "reason_codes": ["REPLACEMENT_PLAN_READY_DRY_RUN"],
        "evidence_refs": ["candidate:%s" % chosen["candidate_id"]],
    }, active_records


def run_maintenance_dry_run(config, now_ns=None, scout_executable=None, deadline=None):
    if config.schema_version != 2 or config.monitor is None or config.storage is None or config.maintenance is None:
        raise ConfigError("CONFIG_SCHEMA_VERSION", "maintenance requires schema version 2 with maintenance section")
    mcfg = config.maintenance
    if not mcfg.enabled or mcfg.mode != "DRY_RUN":
        raise ConfigError("CONFIG_MODE_CONFLICT", "maintenance is disabled or not in DRY_RUN mode")
    if not mcfg.active_checks_enabled:
        raise ConfigError("ACTIVE_CHECKS_NOT_ALLOWED", "active checks require explicit maintenance.active_checks_enabled=true")
    exe = scout_executable or mcfg.scout_executable
    validate_executable(exe)
    if now_ns is None:
        now_ns = time.time_ns()
    now_ns = int(now_ns)
    if deadline is None:
        deadline = time.monotonic() + float(getattr(mcfg, "cycle_time_budget_s", 480))
    parent = os.path.dirname(config.storage.lock_path)
    if parent and not os.path.isdir(parent):
        try:
            os.makedirs(parent, 0o700)
        except OSError:
            pass
    lock_fd = acquire_lock(config.storage.lock_path + ".maintenance")
    if lock_fd is None:
        return {"schema_version": 2, "tool": "wem", "version": TOOL_VERSION, "mode": "DRY_RUN",
                "generated_at": iso_utc_ns(now_ns), "automatic_changes_allowed": False,
                "plan_apply_allowed": False, "production_qualified": False, "outcome": "SKIPPED_OVERLAP",
                "exit_code": 0, "proxies": [], "run_id": None, "warnings": [{"code": "SKIPPED_OVERLAP"}], "errors": []}
    try:
        db_path = config.storage.db_path
        # Phase 1: short read connection; close before any long Scout scan (C07).
        try:
            conn = open_db(db_path, readonly=True)
        except StorageError as exc:
            if exc.code != "STORAGE_NOT_INITIALIZED":
                raise
            init_conn = open_db(db_path, readonly=False, create_parent=True)
            close_db(init_conn)
            conn = open_db(db_path, readonly=True)
        try:
            snapshots = _passive_states(conn, config, now_ns)
            prev_states = {s["entry"].name: fetch_maintenance_state(conn, config.instance_id, s["entry"].name) for s in snapshots}
            existing_candidates = {s["entry"].name: [dict(r) for r in fetch_candidates(conn, config.instance_id, s["entry"].profile)] for s in snapshots}
        finally:
            close_db(conn)

        affected = sum(1 for s in snapshots if s["health_state"] in ("DEGRADED", "SUSPECT"))
        common_guard_active = affected >= mcfg.common_failure_min_proxies
        common_guard = {"active": bool(common_guard_active), "affected": affected,
                        "threshold": mcfg.common_failure_min_proxies}
        eval_results = []
        active_records = []
        for snap in snapshots:
            entry = snap["entry"]
            prev = prev_states[entry.name]
            state, need_verify, need_plan = _transition(prev, snap, mcfg, now_ns, common_guard_active)
            if need_verify:
                per_timeout = _bounded_timeout(
                    mcfg.scout_timeout_s, deadline, attempts=mcfg.active_failure_repeats)
                if per_timeout is None:
                    ver = {"available": False, "attempts_total": mcfg.active_failure_repeats,
                           "attempts_success": 0, "attempts_done": 0,
                           "error_code": "CYCLE_TIME_BUDGET_EXHAUSTED"}
                else:
                    try:
                        target_ip, target_port, canonical_target = split_target(
                            snap.get("effective_active_endpoint") or getattr(entry, "active_endpoint", None))
                        ver = run_verification_batch(
                            exe, target_ip, target_port, canonical_target, mcfg.active_failure_repeats,
                            per_timeout, mcfg.scout_max_stdout_bytes, mcfg.scout_max_stderr_bytes,
                            request_timeout_s=getattr(mcfg, "scout_request_timeout_s", 2),
                            account_file=getattr(mcfg, "scout_account_file", None),
                            stream_json=getattr(mcfg, "scout_stream_json", False),
                        )
                    except ScoutError as exc:
                        ver = {"available": False, "attempts_total": mcfg.active_failure_repeats,
                               "attempts_success": 0, "attempts_done": 0, "error_code": exc.code}
                active_records.append({
                    "proxy_name": entry.name, "candidate_id": None, "generation_uid": snap["generation_uid"],
                    "observed_at_ns": now_ns, "source": "maintenance.active.current", "check_kind": "current",
                    "profile": entry.profile, "attempts_total": ver["attempts_total"],
                    "attempts_success": ver["attempts_success"],
                    "success": 1 if ver["available"] and ver["attempts_success"] == ver["attempts_total"] and ver["attempts_total"] > 0 else 0,
                    "reason_code": ver["error_code"] or ("TUNNEL_VERIFY_OK" if ver["attempts_success"] == ver["attempts_total"] else "TUNNEL_VERIFY_FAILED"),
                    "detail_redacted": ver["error_code"] or "active-check",
                })
                if not ver["available"]:
                    state.update({"state": "UNKNOWN", "failure_start_ns": None, "failure_windows": 0,
                                  "recovery_start_ns": None, "recovery_successes": 0,
                                  "state_since_ns": now_ns, "reasons": [ver["error_code"]]})
                    need_plan = False
                elif ver["attempts_success"] == 0 and ver["attempts_total"] > 0:
                    state.update({"state": "FAILURE_CONFIRMED", "state_since_ns": now_ns,
                                  "reasons": ["SUSTAINED_FAILURE_CONFIRMED"], "recovery_start_ns": None,
                                  "recovery_successes": 0, "cooldown_until_ns": None})
                    need_plan = True
                else:
                    if "RECOVERING_RECHECK" in (state.get("reasons") or []):
                        state.update({"state": "RECOVERING", "reasons": ["RECOVERY_NOT_STABLE"], "recovery_successes": 0})
                    else:
                        state.update({"state": "MONITORING", "reasons": ["ACTIVE_CONFIRMATION_NOT_MET"]})
                    need_plan = False
            plan = None
            candidates_map = {}
            for eff in existing_candidates.get(entry.name, []):
                c = _candidate_from_row(eff, now_ns)
                candidates_map[c["candidate_id"]] = c
            if state["state"] == "FAILURE_CONFIRMED" and need_plan:
                if common_guard_active:
                    plan = {"status": "BLOCKED", "plan_apply_allowed": False,
                            "automatic_changes_allowed": False, "reason_codes": ["COMMON_FAILURE_GUARD"],
                            "candidate_id": None}
                elif snap["ambiguous"]:
                    plan = {"status": "BLOCKED", "plan_apply_allowed": False,
                            "automatic_changes_allowed": False, "reason_codes": ["AMBIGUOUS_HISTORY"], "candidate_id": None}
                elif not snap["generation_known"]:
                    plan = {"status": "BLOCKED", "plan_apply_allowed": False,
                            "automatic_changes_allowed": False, "reason_codes": ["GENERATION_UNKNOWN"], "candidate_id": None}
                else:
                    plan, extra_records = _plan_for_failure(
                        config, mcfg, exe, snap, candidates_map, now_ns, deadline=deadline)
                    active_records.extend(extra_records)
            elif state["state"] == "COOLDOWN":
                plan = {"status": "BLOCKED", "plan_apply_allowed": False,
                        "automatic_changes_allowed": False, "reason_codes": ["COOLDOWN_ACTIVE"], "candidate_id": None}
            elif snap["health_state"] == "HEALTHY":
                plan = None
            if state["state"] == "UNKNOWN" and entry.profile in OBSERVATION_ONLY_REASONS:
                plan = None
            eval_results.append({"snap": snap, "state": state, "plan": plan, "candidates": candidates_map})

        # Phase 2: short write transaction; no scan/lock held during SQLite write.
        conn = open_db(db_path, readonly=False, create_parent=True)
        try:
            with write_transaction(conn):
                run_id = insert_maintenance_run(conn, now_ns, now_ns, "DRY_RUN", "DRY_RUN", _fp(config), None)
                proxy_reports = []
                overall = "HEALTHY"
                for res in eval_results:
                    snap = res["snap"]
                    entry = snap["entry"]
                    st = res["state"]
                    for rec in active_records:
                        if rec["proxy_name"] not in (None, entry.name):
                            continue
                        if rec["proxy_name"] is None and rec["check_kind"] == "candidate" and entry.profile != rec["profile"]:
                            continue
                        if rec["candidate_id"] is not None and rec["candidate_id"] not in res["candidates"]:
                            continue
                        insert_active_verification(
                            conn, run_id, config.instance_id, rec["proxy_name"], rec["candidate_id"],
                            rec["generation_uid"], rec["observed_at_ns"], rec["source"], rec["check_kind"],
                            rec["profile"], rec["attempts_total"], rec["attempts_success"], rec["success"],
                            rec["reason_code"], rec["detail_redacted"],
                        )
                    for c in res["candidates"].values():
                        upsert_candidate(conn, c)
                    upsert_maintenance_state(
                        conn, config.instance_id, entry.name, st["state"], st["state_since_ns"],
                        st.get("failure_start_ns"), st.get("failure_windows", 0),
                        st.get("recovery_start_ns"), st.get("recovery_successes", 0),
                        st.get("cooldown_until_ns"), now_ns, json.dumps(st.get("reasons") or [], sort_keys=True),
                    )
                    if st["state"] in ("FAILURE_CONFIRMED", "RECOVERING", "COOLDOWN", "UNKNOWN") or snap["health_state"] in ("DEGRADED", "SUSPECT"):
                        overall = "DEGRADED" if overall == "HEALTHY" else overall
                    proxy_reports.append({
                        "name": entry.name, "profile": entry.profile, "transport": entry.transport,
                        "path_kind": entry.path_kind, "generation": entry.generation,
                        "generation_uid": snap["generation_uid"], "generation_state": (
                            "KNOWN_OPERATOR_ASSERTED" if snap["generation_known"] else
                            ("AMBIGUOUS_HISTORY" if snap["ambiguous"] else "GENERATION_UNKNOWN")),
                        "health_state": snap["health_state"], "maintenance_state": st["state"],
                        "state_since_ns": st["state_since_ns"], "reason_codes": list(st.get("reasons") or []),
                        "cooldown_until_ns": st.get("cooldown_until_ns"),
                        "common_failure_guard": bool(common_guard_active),
                        "plan": res["plan"],
                        "candidate_count": len(res["candidates"]),
                        "suitable_candidate_count": sum(1 for c in res["candidates"].values() if c.get("suitability") == "SUITABLE"),
                    })
                prune_retention(conn, now_ns, config.monitor.retention_days,
                                generation_history_retention_days=mcfg.generation_history_retention_days,
                                active_retention_days=mcfg.active_retention_days,
                                candidate_retention_days=mcfg.candidate_retention_days)
        finally:
            close_db(conn)
        exit_code = 0 if overall == "HEALTHY" else 3
        return {
            "schema_version": 2, "tool": "wem", "version": TOOL_VERSION, "mode": "DRY_RUN",
            "generated_at": iso_utc_ns(now_ns), "automatic_changes_allowed": False,
            "plan_apply_allowed": False, "production_qualified": False, "outcome": "DRY_RUN",
            "exit_code": exit_code, "run_id": run_id, "common_failure_guard": common_guard,
            "proxies": proxy_reports, "overall_state": overall, "warnings": [], "errors": [],
        }
    finally:
        release_lock(lock_fd)


def render_maintenance_json(report):
    return json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True)


def render_maintenance_human(report):
    lines = ["WEM Maintenance %s  Mode: %s  NOT PRODUCTION QUALIFIED" % (
        report.get("version", "?"), report.get("mode", "DRY_RUN"))]
    lines.append("Generated: %s   Outcome: %s   Run: %s" % (
        report.get("generated_at", "?"), report.get("outcome", "-"), report.get("run_id", "-")))
    guard = report.get("common_failure_guard") or {}
    lines.append("Common failure guard: %s (affected=%s threshold=%s)" % (
        "ACTIVE" if guard.get("active") else "inactive", guard.get("affected", 0), guard.get("threshold", "-")))
    for p in report.get("proxies", []):
        lines.append("%s [%s] health=%s maintenance=%s generation=%s" % (
            p.get("name"), p.get("profile"), p.get("health_state"), p.get("maintenance_state"),
            p.get("generation_state")))
        lines.append("  reasons: %s" % (", ".join(p.get("reason_codes") or []) or "-"))
        plan = p.get("plan")
        if isinstance(plan, dict):
            lines.append("  plan: %s candidate=%s apply_allowed=false reasons=%s" % (
                plan.get("status"), plan.get("candidate_id") or "none",
                ",".join(plan.get("reason_codes") or [])))
        else:
            lines.append("  plan: none")
    lines.append("Automatic changes: DISABLED   Plan apply allowed: false   Production qualified: false")
    return "\n".join(lines)
