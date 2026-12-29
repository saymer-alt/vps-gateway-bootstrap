"""WEM MVP-4 transactional endpoint replacement and crash recovery.

Single-writer maintenance lock, durable SQLite journal, atomic config backup,
minimal YAML server/port patch, external-change gate, apply via permitted adapter,
independent post-apply verification, commit/rollback and BLOCKED_MANUAL_RECOVERY.
"""
import ipaddress
import json
import os
import time

from .apply_adapter import build_managed_adapter
from .config import ConfigError
from .maintenance import (
    OBSERVATION_ONLY_REASONS,
    _bounded_timeout,
    _candidate_from_row,
    _fp,
    _passive_states,
    _plan_for_failure,
    _transition,
)
from .models import (
    ApiError,
    CrashSimulated,
    ScoutError,
    StorageError,
    TOOL_VERSION,
    TransactionError,
)
from .monitor import iso_utc_ns
from .redact import redact_text
from .scout_runner import (
    run_verification_batch,
    split_target,
    validate_executable,
)
from .storage import (
    acquire_lock,
    close_db,
    count_recent_auto_attempts,
    create_transaction,
    fetch_active_blocks,
    fetch_candidates,
    fetch_generations,
    fetch_interrupted_transactions,
    fetch_journal_events,
    fetch_latest_run,
    fetch_maintenance_state,
    fetch_observations,
    has_active_block,
    insert_active_verification,
    insert_journal_event,
    insert_maintenance_run,
    open_db,
    prune_retention,
    release_lock,
    update_transaction,
    upsert_automation_block,
    upsert_candidate,
    upsert_maintenance_state,
    write_transaction,
)

SEC = 1000000000


def _call_hook(hook, name):
    if hook is not None:
        hook(name)


def _open_write(config):
    return open_db(config.storage.db_path, readonly=False, create_parent=True)


def _ensure_db(config):
    conn = _open_write(config)
    close_db(conn)


def _open_read(config):
    try:
        return open_db(config.storage.db_path, readonly=True)
    except StorageError as exc:
        if exc.code != "STORAGE_NOT_INITIALIZED":
            raise
        init_conn = _open_write(config)
        close_db(init_conn)
        return open_db(config.storage.db_path, readonly=True)


def _safe_read_sha(adapter):
    try:
        return adapter.read_sha256()
    except Exception:
        return None


def _parse_endpoint(endpoint):
    if not isinstance(endpoint, str) or not endpoint.strip() or any(ch.isspace() for ch in endpoint):
        raise TransactionError("CANDIDATE_ENDPOINT_INVALID", "candidate endpoint is invalid")
    if endpoint.startswith("["):
        if "]:" not in endpoint:
            raise TransactionError("CANDIDATE_ENDPOINT_INVALID", "candidate endpoint is invalid")
        host, port_text = endpoint[1:].split("]:", 1)
    else:
        if endpoint.count(":") != 1:
            raise TransactionError("CANDIDATE_ENDPOINT_INVALID", "candidate endpoint is invalid")
        host, port_text = endpoint.rsplit(":", 1)
    try:
        ipaddress.ip_address(host)
        port = int(port_text)
    except ValueError:
        raise TransactionError("CANDIDATE_ENDPOINT_INVALID", "candidate endpoint is invalid") from None
    if port < 1 or port > 65535:
        raise TransactionError("CANDIDATE_ENDPOINT_INVALID", "candidate endpoint is invalid")
    return host, port


def _mark_tx(config, tx_id, instance_id, now_ns, stage=None, outcome=None, reason_code=None,
             rollback_result=None, finished=False, event_stage=None, detail=""):
    conn = _open_write(config)
    try:
        with write_transaction(conn):
            update_transaction(
                conn, tx_id, now_ns, stage=stage, outcome=outcome, reason_code=reason_code,
                rollback_result=rollback_result, finished=finished,
            )
            if event_stage:
                insert_journal_event(conn, tx_id, instance_id, now_ns, event_stage,
                                     redact_text(detail or event_stage))
    finally:
        close_db(conn)


def _set_cooldown_conn(conn, config, proxy_name, now_ns):
    mcfg = config.maintenance
    until = now_ns + mcfg.cooldown_s * SEC
    row = fetch_maintenance_state(conn, config.instance_id, proxy_name)
    if row is None:
        upsert_maintenance_state(
            conn, config.instance_id, proxy_name, "COOLDOWN", now_ns, None, 0, None, 0,
            until, now_ns, json.dumps(["COOLDOWN_ACTIVE"], sort_keys=True))
        return until
    prev_until = row.get("cooldown_until_ns")
    if prev_until is not None and prev_until > until:
        until = prev_until
    state_since = row["state_since_ns"] if row["state"] == "COOLDOWN" else now_ns
    conn.execute(
        "UPDATE maintenance_state SET state=?, state_since_ns=?, failure_start_ns=NULL, failure_windows=0, "
        "recovery_start_ns=NULL, recovery_successes=0, cooldown_until_ns=?, last_eval_ns=?, reasons_json=? "
        "WHERE instance_id=? AND proxy_name=?",
        ("COOLDOWN", state_since, until, now_ns,
         json.dumps(["COOLDOWN_ACTIVE"], sort_keys=True), config.instance_id, proxy_name))
    return until


def _set_cooldown(config, proxy_name, now_ns):
    conn = _open_write(config)
    try:
        with write_transaction(conn):
            return _set_cooldown_conn(conn, config, proxy_name, now_ns)
    finally:
        close_db(conn)


def _advance_generation(conn, config, proxy_name, now_ns):
    row = conn.execute(
        "SELECT generation_uid, generation_id, generation_source, profile, transport, path_kind "
        "FROM proxy_generations WHERE instance_id=? AND proxy_name=? AND active=1",
        (config.instance_id, proxy_name)).fetchone()
    if row is None:
        entry = [e for e in config.allowlist if e.name == proxy_name][0]
        token = entry.generation
        source = "operator_config" if token else "unknown"
        conn.execute(
            "INSERT INTO proxy_generations (instance_id, proxy_name, generation_id, generation_source, "
            "profile, transport, path_kind, started_at_ns, boundary_cutoff_ns, active) VALUES (?,?,?,?,?,?,?,?,?,1)",
            (config.instance_id, proxy_name, token, source, entry.profile, entry.transport,
             entry.path_kind, now_ns, now_ns))
        return True
    conn.execute("UPDATE proxy_generations SET ended_at_ns=?, active=0 WHERE generation_uid=?",
                 (now_ns, row[0]))
    conn.execute(
        "INSERT INTO proxy_generations (instance_id, proxy_name, generation_id, generation_source, "
        "profile, transport, path_kind, started_at_ns, boundary_cutoff_ns, active) VALUES (?,?,?,?,?,?,?,?,?,1)",
        (config.instance_id, proxy_name, row[1], row[2], row[3], row[4], row[5], now_ns, now_ns))
    return True


def _block_manual_recovery(config, tx_id, instance_id, proxy_name, now_ns, reason_redacted):
    conn = _open_write(config)
    try:
        with write_transaction(conn):
            upsert_automation_block(conn, instance_id, "", "BLOCKED_MANUAL_RECOVERY",
                                    redact_text(reason_redacted), now_ns)
    finally:
        close_db(conn)


def _evaluate_cycle(config, now_ns, exe, deadline=None):
    """Phase 1 evaluation copied from MVP-3 DRY_RUN, without holding a DB transaction."""
    conn = _open_read(config)
    try:
        snapshots = _passive_states(conn, config, now_ns)
        prev_states = {s["entry"].name: fetch_maintenance_state(conn, config.instance_id, s["entry"].name)
                       for s in snapshots}
        existing_candidates = {s["entry"].name: [dict(r) for r in fetch_candidates(conn, config.instance_id, s["entry"].profile)]
                               for s in snapshots}
    finally:
        close_db(conn)
    mcfg = config.maintenance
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
    return {
        "eval_results": eval_results,
        "active_records": active_records,
        "common_guard": common_guard,
        "common_guard_active": common_guard_active,
    }


def _persist_cycle(config, eval_data, now_ns, run_mode, outcome_label, target_override=None):
    mcfg = config.maintenance
    eval_results = eval_data["eval_results"]
    active_records = eval_data["active_records"]
    common_guard_active = eval_data["common_guard_active"]
    conn = _open_write(config)
    try:
        with write_transaction(conn):
            run_id = insert_maintenance_run(conn, now_ns, now_ns, outcome_label, run_mode, _fp(config), None)
            proxy_reports = []
            overall = "HEALTHY"
            for res in eval_results:
                snap = res["snap"]
                entry = snap["entry"]
                st = dict(res["state"])
                if target_override and entry.name == target_override["proxy_name"]:
                    st.update(target_override["state"])
                    res["state"] = st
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
                if st["state"] in ("FAILURE_CONFIRMED", "RECOVERING", "COOLDOWN", "UNKNOWN", "BLOCKED_MANUAL_RECOVERY") or snap["health_state"] in ("DEGRADED", "SUSPECT"):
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
    return run_id, proxy_reports, overall


def _base_report(config, mode, now_ns, outcome, exit_code):
    auto_allowed = bool(
        config.maintenance is not None and config.maintenance.mode == "AUTO_MAINTENANCE"
        and config.maintenance.auto_maintenance_enabled)
    return {
        "schema_version": 2,
        "tool": "wem",
        "version": TOOL_VERSION,
        "mode": mode,
        "generated_at": iso_utc_ns(now_ns),
        "automatic_changes_allowed": auto_allowed,
        "plan_apply_allowed": False,
        "production_qualified": False,
        "outcome": outcome,
        "exit_code": exit_code,
        "run_id": None,
        "common_failure_guard": None,
        "proxies": [],
        "recovery": [],
        "transaction": None,
        "warnings": [],
        "errors": [],
    }


def _recover_locked(config, now_ns, adapter, hook=None):
    conn = _open_read(config)
    try:
        interrupted = fetch_interrupted_transactions(conn, config.instance_id)
        reload_flags = {}
        for tx in interrupted:
            reload_flags[tx["transaction_id"]] = any(
                e.get("stage") == "RELOAD_ACK" for e in fetch_journal_events(conn, tx["transaction_id"]))
    finally:
        close_db(conn)
    results = []
    for tx in interrupted:
        tx_id = tx["transaction_id"]
        instance_id = tx["instance_id"]
        proxy_name = tx["proxy_name"]
        stage = tx["stage"]
        reload_requested = reload_flags.get(tx_id, False)
        result = {
            "transaction_id": tx_id, "proxy_name": proxy_name, "stage_before": stage,
            "outcome": None, "reason_codes": [], "rollback_result": None,
        }
        if stage == "PREPARED":
            current = _safe_read_sha(adapter)
            if current == tx["original_sha256"]:
                _mark_tx(config, tx_id, instance_id, now_ns, stage="ABORTED", outcome="ABORTED",
                         reason_code="CRASH_RECOVERED_BEFORE_APPLY", finished=True,
                         event_stage="RECOVERED_ABORTED", detail="CRASH_RECOVERED_BEFORE_APPLY")
                result.update({"outcome": "ABORTED", "reason_codes": ["CRASH_RECOVERED_BEFORE_APPLY"]})
                _set_cooldown(config, proxy_name, now_ns)
            else:
                reason = "CRASH_UNEXPECTED_CONFIG_STATE" if current == tx.get("candidate_sha256") else "CONFIG_CHANGED_EXTERNALLY"
                _mark_tx(config, tx_id, instance_id, now_ns, stage="BLOCKED_MANUAL_RECOVERY",
                         outcome="BLOCKED_MANUAL_RECOVERY", reason_code=reason, finished=True,
                         event_stage="BLOCKED_MANUAL_RECOVERY", detail=reason)
                _block_manual_recovery(config, tx_id, instance_id, proxy_name, now_ns, reason)
                result.update({"outcome": "BLOCKED_MANUAL_RECOVERY",
                               "reason_codes": [reason, "BLOCKED_MANUAL_RECOVERY"]})
        else:
            current = _safe_read_sha(adapter)
            if current == tx["original_sha256"]:
                try:
                    if reload_requested:
                        rb_ack = adapter.reload_config(config.transaction.config_path) or {}
                        rb_status = rb_ack.get("ack_status") if isinstance(rb_ack, dict) else None
                        _mark_tx(config, tx_id, instance_id, now_ns,
                                 event_stage="RECOVERY_RELOAD_ACK", detail="ack_status=%s" % rb_status)
                    _mark_tx(config, tx_id, instance_id, now_ns, stage="ROLLED_BACK", outcome="ROLLED_BACK",
                             reason_code="CRASH_RECOVERED_ORIGINAL", rollback_result="OK", finished=True,
                             event_stage="RECOVERED_ORIGINAL", detail="CRASH_RECOVERED_ORIGINAL")
                    _set_cooldown(config, proxy_name, now_ns)
                    result.update({"outcome": "ROLLED_BACK", "rollback_result": "OK",
                                   "reason_codes": ["CRASH_RECOVERED_ORIGINAL"]})
                except CrashSimulated:
                    raise
                except Exception as exc:
                    rb_code = getattr(exc, "code", None) or "ROLLBACK_RELOAD_FAILED"
                    _mark_tx(config, tx_id, instance_id, now_ns, stage="ROLLBACK_FAILED",
                             outcome="BLOCKED_MANUAL_RECOVERY", reason_code="ROLLBACK_FAILED",
                             rollback_result="FAILED:" + rb_code, finished=False,
                             event_stage="ROLLBACK_FAILED", detail=rb_code)
                    _mark_tx(config, tx_id, instance_id, now_ns, stage="BLOCKED_MANUAL_RECOVERY",
                             outcome="BLOCKED_MANUAL_RECOVERY", reason_code="ROLLBACK_FAILED",
                             rollback_result="FAILED:" + rb_code, finished=True,
                             event_stage="BLOCKED_MANUAL_RECOVERY", detail="ROLLBACK_FAILED")
                    _block_manual_recovery(config, tx_id, instance_id, proxy_name, now_ns, "ROLLBACK_FAILED")
                    result.update({"outcome": "BLOCKED_MANUAL_RECOVERY", "rollback_result": "FAILED:" + rb_code,
                                   "reason_codes": ["ROLLBACK_FAILED", "BLOCKED_MANUAL_RECOVERY"]})
            elif current != tx.get("candidate_sha256"):
                reason = "CONFIG_CHANGED_EXTERNALLY"
                _mark_tx(config, tx_id, instance_id, now_ns, stage="BLOCKED_MANUAL_RECOVERY",
                         outcome="BLOCKED_MANUAL_RECOVERY", reason_code=reason, finished=True,
                         event_stage="BLOCKED_MANUAL_RECOVERY", detail=reason)
                _block_manual_recovery(config, tx_id, instance_id, proxy_name, now_ns, reason)
                result.update({"outcome": "BLOCKED_MANUAL_RECOVERY",
                               "reason_codes": [reason, "BLOCKED_MANUAL_RECOVERY"]})
            else:
                _mark_tx(config, tx_id, instance_id, now_ns, stage="ROLLING_BACK",
                         event_stage="ROLLBACK_STARTED", detail="CRASH_RECOVERY_ROLLBACK")
                _call_hook(hook, "recovery_before_restore")
                try:
                    if not tx.get("backup_path"):
                        raise TransactionError("ROLLBACK_BACKUP_MISSING", "backup path is missing")
                    allowed_current = [tx["original_sha256"]]
                    if tx.get("candidate_sha256"):
                        allowed_current.append(tx["candidate_sha256"])
                    adapter.restore_from_backup(
                        tx["backup_path"], tx["original_sha256"], allowed_current, mode=None)
                    if adapter.read_sha256() != tx["original_sha256"]:
                        raise TransactionError("ROLLBACK_RESTORE_FAILED", "rollback readback mismatch")
                    if reload_requested:
                        rb_ack = adapter.reload_config(config.transaction.config_path) or {}
                        rb_status = rb_ack.get("ack_status") if isinstance(rb_ack, dict) else None
                        _mark_tx(config, tx_id, instance_id, now_ns,
                                 event_stage="RECOVERY_RELOAD_ACK", detail="ack_status=%s" % rb_status)
                    _mark_tx(config, tx_id, instance_id, now_ns, stage="ROLLED_BACK", outcome="ROLLED_BACK",
                             reason_code="CRASH_RECOVERED_ROLLED_BACK", rollback_result="OK", finished=True,
                             event_stage="RECOVERED_ROLLED_BACK", detail="CRASH_RECOVERED_ROLLED_BACK")
                    _set_cooldown(config, proxy_name, now_ns)
                    result.update({"outcome": "ROLLED_BACK", "rollback_result": "OK",
                                   "reason_codes": ["CRASH_RECOVERED_ROLLED_BACK"]})
                except CrashSimulated:
                    raise
                except Exception as exc:
                    rb_code = getattr(exc, "code", None) or "ROLLBACK_FAILED"
                    _mark_tx(config, tx_id, instance_id, now_ns, stage="ROLLBACK_FAILED",
                             outcome="BLOCKED_MANUAL_RECOVERY", reason_code="ROLLBACK_FAILED",
                             rollback_result="FAILED:" + rb_code, finished=False,
                             event_stage="ROLLBACK_FAILED", detail=rb_code)
                    _mark_tx(config, tx_id, instance_id, now_ns, stage="BLOCKED_MANUAL_RECOVERY",
                             outcome="BLOCKED_MANUAL_RECOVERY", reason_code="ROLLBACK_FAILED",
                             rollback_result="FAILED:" + rb_code, finished=True,
                             event_stage="BLOCKED_MANUAL_RECOVERY", detail="ROLLBACK_FAILED")
                    _block_manual_recovery(config, tx_id, instance_id, proxy_name, now_ns, "ROLLBACK_FAILED")
                    result.update({"outcome": "BLOCKED_MANUAL_RECOVERY", "rollback_result": "FAILED:" + rb_code,
                                   "reason_codes": ["ROLLBACK_FAILED", "BLOCKED_MANUAL_RECOVERY"]})
        results.append(result)
    return results


def recover_transactions(config, now_ns=None, adapter=None):
    """Explicit recovery entry point; restores safe state after an interrupted transaction."""
    if config.schema_version != 2 or config.storage is None or config.transaction is None:
        raise ConfigError("CONFIG_SCHEMA_VERSION", "recovery requires schema version 2 with transaction section")
    if now_ns is None:
        now_ns = time.time_ns()
    now_ns = int(now_ns)
    parent = os.path.dirname(config.storage.lock_path)
    if parent and not os.path.isdir(parent):
        try:
            os.makedirs(parent, 0o700)
        except OSError:
            pass
    lock_fd = acquire_lock(config.storage.lock_path + ".maintenance")
    if lock_fd is None:
        report = _base_report(config, "RECOVERY", now_ns, "SKIPPED_OVERLAP", 0)
        report["warnings"].append({"code": "SKIPPED_OVERLAP", "message": "maintenance lock is held"})
        return report
    try:
        _ensure_db(config)
        if adapter is None:
            need_network = False
            conn = _open_read(config)
            try:
                for tx in fetch_interrupted_transactions(conn, config.instance_id):
                    if any(e.get("stage") == "RELOAD_ACK" for e in fetch_journal_events(conn, tx["transaction_id"])):
                        need_network = True
                        break
            finally:
                close_db(conn)
            adapter = build_managed_adapter(config, allow_network=need_network)
        results = _recover_locked(config, now_ns, adapter)
        blocked = any(r["outcome"] == "BLOCKED_MANUAL_RECOVERY" for r in results)
        outcome = "BLOCKED_MANUAL_RECOVERY" if blocked else ("RECOVERED" if results else "NOTHING_TO_RECOVER")
        report = _base_report(config, "RECOVERY", now_ns, outcome, 4 if blocked else 0)
        report["recovery"] = results
        return report
    finally:
        release_lock(lock_fd)


def _check_gate(config, eval_data, now_ns):
    mcfg = config.maintenance
    tcfg = config.transaction
    target_name = tcfg.proxy_name
    matching = [r for r in eval_data["eval_results"] if r["snap"]["entry"].name == target_name]
    if not matching:
        return {"eligible": False, "reasons": ["TRANSACTION_TARGET_NOT_IN_ALLOWLIST"], "res": None,
                "candidate": None, "endpoint": None}
    res = matching[0]
    snap = res["snap"]
    st = res["state"]
    entry = snap["entry"]
    reasons = []
    if entry.profile != "DIRECT-WG" or entry.transport != "wireguard" or entry.path_kind != "direct":
        reasons.append("PROFILE_NOT_MANAGED")
    if eval_data["common_guard_active"]:
        reasons.append("COMMON_FAILURE_GUARD")
    if st.get("cooldown_until_ns") is not None and now_ns < st["cooldown_until_ns"]:
        reasons.append("COOLDOWN_ACTIVE")
    state_name = st["state"]
    if state_name == "UNKNOWN":
        reasons.append("UNKNOWN_BLOCKED")
        for r in st.get("reasons") or []:
            if r not in reasons:
                reasons.append(r)
    elif state_name == "RECOVERING":
        reasons.append("RECOVERING_BLOCKED")
    elif state_name == "COOLDOWN":
        reasons.append("COOLDOWN_ACTIVE")
    elif state_name == "HEALTHY":
        reasons.append("HEALTHY_NO_LATENCY_REPLACEMENT")
    elif state_name not in ("FAILURE_CONFIRMED",):
        reasons.append("MAINTENANCE_NOT_CONFIRMED")
        if snap["health_state"] == "HEALTHY" and "HEALTHY_NO_LATENCY_REPLACEMENT" not in reasons:
            reasons.append("HEALTHY_NO_LATENCY_REPLACEMENT")
    if not snap["generation_known"]:
        reasons.append("GENERATION_UNKNOWN")
    if snap["ambiguous"]:
        reasons.append("AMBIGUOUS_HISTORY")
    plan = res["plan"]
    candidate = None
    endpoint = None
    if state_name == "FAILURE_CONFIRMED":
        if not isinstance(plan, dict) or plan.get("status") != "PLAN_READY":
            if isinstance(plan, dict):
                for code in plan.get("reason_codes") or []:
                    if code not in reasons:
                        reasons.append(code)
            if "PLAN_NOT_READY" not in reasons:
                reasons.append("PLAN_NOT_READY")
        else:
            cid = plan.get("candidate_id")
            candidate = res["candidates"].get(cid)
            if candidate is None:
                reasons.append("CANDIDATE_MISSING")
            else:
                if (candidate.get("suitability") != "SUITABLE"
                        or candidate.get("qualification") != "TUNNEL_VERIFIED"
                        or candidate.get("fresh_until_ns", 0) < now_ns
                        or candidate.get("verification_attempts", 0) != mcfg.active_failure_repeats
                        or candidate.get("verification_successes", 0) != mcfg.active_failure_repeats
                        or candidate.get("profile") != entry.profile
                        or candidate.get("transport") != entry.transport
                        or candidate.get("path_kind") != entry.path_kind):
                    reasons.append("CANDIDATE_NOT_ELIGIBLE")
                try:
                    endpoint = _parse_endpoint(candidate.get("endpoint"))
                except TransactionError as exc:
                    reasons.append(exc.code)
    # de-duplicate preserving order
    deduped = []
    for r in reasons:
        if r not in deduped:
            deduped.append(r)
    return {"eligible": not deduped, "reasons": deduped, "res": res,
            "candidate": candidate, "endpoint": endpoint}


def _apply_transaction(config, now_ns, adapter, proxy_name, preview, hook=None):
    tcfg = config.transaction
    instance_id = config.instance_id
    original_sha = preview["original_sha256"]
    candidate_sha = preview["candidate_sha256"]
    backup_path = None
    backup_sha = None
    ack_status = None
    delay_ms = None
    generation_advanced = False

    # 1. durable PREPARED journal entry
    conn = _open_write(config)
    try:
        with write_transaction(conn):
            tx_id = create_transaction(
                conn, instance_id, proxy_name, "DIRECT-WG", tcfg.config_path,
                original_sha, candidate_sha, preview["old_server"], preview["old_port"],
                preview["new_server"], preview["new_port"], "PREPARED", "IN_PROGRESS", "PREPARED", now_ns)
            insert_journal_event(conn, tx_id, instance_id, now_ns, "PREPARED",
                                 redact_text("diff=server,port"))
    finally:
        close_db(conn)
    _call_hook(hook, "after_prepared")

    # 2. consistent durable backup (file or privileged broker)
    try:
        backup_path, backup_sha = adapter.backup_for_tx(str(tx_id), original_sha)
    except CrashSimulated:
        raise
    except Exception as exc:
        code = getattr(exc, "code", None) or "BACKUP_CREATE_FAILED"
        _mark_tx(config, tx_id, instance_id, now_ns, stage="ABORTED", outcome="BLOCKED",
                 reason_code=code, finished=True, event_stage="APPLY_ABORTED", detail=code)
        return {"transaction_id": tx_id, "stage": "ABORTED", "outcome": "BLOCKED",
                "reason_codes": [code], "backup_created": False, "rollback_result": None,
                "generation_advanced": False, "diff_paths": preview["diff_paths"],
                "old_server": preview["old_server"], "old_port": preview["old_port"],
                "new_server": preview["new_server"], "new_port": preview["new_port"],
                "reload_ack_status": None, "functional_delay_ms": None, "exit_code": 3}
    conn = _open_write(config)
    try:
        with write_transaction(conn):
            update_transaction(conn, tx_id, now_ns, backup_path=backup_path, backup_sha256=backup_sha)
            insert_journal_event(conn, tx_id, instance_id, now_ns, "BACKUP_CREATED", "backup_sha256_recorded")
    finally:
        close_db(conn)
    _call_hook(hook, "after_backup")

    # 3. durable APPLYING intent before any write
    _mark_tx(config, tx_id, instance_id, now_ns, stage="APPLYING", event_stage="APPLY_REQUESTED",
             detail="candidate_ready")
    _call_hook(hook, "before_apply_write")

    applied_write_attempted = False
    failure_code = None
    tx_result = None
    try:
        applied_result = adapter.apply_endpoint(
            str(tx_id), proxy_name, preview["new_server"], preview["new_port"], original_sha)
        applied_write_attempted = True
        if applied_result.get("candidate_sha256") != candidate_sha:
            raise TransactionError("CANDIDATE_HASH_MISMATCH", "applied candidate hash does not match preview")
        _call_hook(hook, "after_apply_write")
        _mark_tx(config, tx_id, instance_id, now_ns, stage="APPLIED", event_stage="APPLIED",
                 detail="config_written")
        _call_hook(hook, "after_applied")
        _mark_tx(config, tx_id, instance_id, now_ns, stage="VERIFYING", event_stage="VERIFYING",
                 detail="verification_started")
        _call_hook(hook, "before_verify")
        ack = adapter.reload_config(tcfg.config_path) or {}
        if isinstance(ack, dict):
            ack_status = ack.get("ack_status")
        conn = _open_write(config)
        try:
            with write_transaction(conn):
                insert_journal_event(conn, tx_id, instance_id, now_ns, "RELOAD_ACK",
                                     redact_text("ack_status=%s" % ack_status))
        finally:
            close_db(conn)
        _call_hook(hook, "after_reload_request")
        if adapter.read_sha256() != candidate_sha:
            raise TransactionError("CONFIG_READBACK_MISMATCH", "candidate readback mismatch")
        delay_ms = adapter.verify_functional(proxy_name)
        conn = _open_write(config)
        try:
            with write_transaction(conn):
                insert_journal_event(conn, tx_id, instance_id, now_ns, "FUNCTIONAL_VERIFIED",
                                     redact_text("delay_ms=%s" % delay_ms))
        finally:
            close_db(conn)
        _call_hook(hook, "after_verification")
        conn = _open_write(config)
        try:
            with write_transaction(conn):
                update_transaction(conn, tx_id, now_ns, stage="COMMITTED", outcome="COMMITTED",
                                   reason_code="COMMITTED", finished=True)
                insert_journal_event(conn, tx_id, instance_id, now_ns, "COMMITTED",
                                     redact_text("diff=server,port"))
                generation_advanced = _advance_generation(conn, config, proxy_name, now_ns)
                cooldown_until = _set_cooldown_conn(conn, config, proxy_name, now_ns)
        finally:
            close_db(conn)
        _call_hook(hook, "after_commit")
        tx_result = {
            "transaction_id": tx_id, "stage": "COMMITTED", "outcome": "COMMITTED",
            "reason_codes": ["COMMITTED"], "backup_created": True, "rollback_result": None,
            "generation_advanced": bool(generation_advanced), "diff_paths": preview["diff_paths"],
            "old_server": preview["old_server"], "old_port": preview["old_port"],
            "new_server": preview["new_server"], "new_port": preview["new_port"],
            "reload_ack_status": ack_status, "functional_delay_ms": delay_ms,
            "cooldown_until_ns": cooldown_until, "exit_code": 0,
        }
        return tx_result
    except CrashSimulated:
        raise
    except Exception as exc:
        failure_code = getattr(exc, "code", None) or "TRANSACTION_FAILED"
        current_sha = _safe_read_sha(adapter)
        # External edit / pre-write validation failure: never overwrite foreign content.
        external_change = (
            failure_code == "CONFIG_CHANGED_EXTERNALLY"
            or (current_sha is not None and current_sha not in (original_sha, candidate_sha))
        )
        if not applied_write_attempted and (external_change or current_sha == original_sha):
            reason = failure_code if failure_code else "CONFIG_CHANGED_EXTERNALLY"
            _mark_tx(config, tx_id, instance_id, now_ns, stage="ABORTED", outcome="BLOCKED",
                     reason_code=reason, finished=True, event_stage="APPLY_ABORTED",
                     detail=reason)
            return {"transaction_id": tx_id, "stage": "ABORTED", "outcome": "BLOCKED",
                    "reason_codes": [reason], "backup_created": True, "rollback_result": None,
                    "generation_advanced": False, "diff_paths": preview["diff_paths"],
                    "old_server": preview["old_server"], "old_port": preview["old_port"],
                    "new_server": preview["new_server"], "new_port": preview["new_port"],
                    "reload_ack_status": ack_status, "functional_delay_ms": delay_ms, "exit_code": 3}
        # Roll back.
        _mark_tx(config, tx_id, instance_id, now_ns, stage="ROLLING_BACK",
                 event_stage="ROLLBACK_STARTED", detail=failure_code)
        _call_hook(hook, "before_rollback_restore")
        try:
            allowed_current = [candidate_sha, original_sha]
            adapter.restore_from_backup(backup_path, original_sha, allowed_current, mode=None)
            if adapter.read_sha256() != original_sha:
                raise TransactionError("ROLLBACK_RESTORE_FAILED", "rollback readback mismatch")
            rollback_ack_status = None
            if ack_status is not None:
                rb_ack = adapter.reload_config(tcfg.config_path) or {}
                if isinstance(rb_ack, dict):
                    rollback_ack_status = rb_ack.get("ack_status")
            _call_hook(hook, "after_rollback")
            conn = _open_write(config)
            try:
                with write_transaction(conn):
                    if rollback_ack_status is not None:
                        insert_journal_event(conn, tx_id, instance_id, now_ns, "ROLLBACK_RELOAD_ACK",
                                             redact_text("ack_status=%s" % rollback_ack_status))
                    update_transaction(conn, tx_id, now_ns, stage="ROLLED_BACK", outcome="ROLLED_BACK",
                                       reason_code=failure_code, rollback_result="OK", finished=True)
                    insert_journal_event(conn, tx_id, instance_id, now_ns, "ROLLED_BACK",
                                         redact_text("reason=%s rollback=OK" % failure_code))
                    cooldown_until = _set_cooldown_conn(conn, config, proxy_name, now_ns)
            finally:
                close_db(conn)
            return {"transaction_id": tx_id, "stage": "ROLLED_BACK", "outcome": "ROLLED_BACK",
                    "reason_codes": [failure_code, "ROLLBACK_OK"], "backup_created": True,
                    "rollback_result": "OK", "generation_advanced": False,
                    "diff_paths": preview["diff_paths"], "old_server": preview["old_server"],
                    "old_port": preview["old_port"], "new_server": preview["new_server"],
                    "new_port": preview["new_port"], "reload_ack_status": ack_status,
                    "rollback_reload_ack_status": rollback_ack_status,
                    "functional_delay_ms": delay_ms, "cooldown_until_ns": cooldown_until, "exit_code": 3}
        except CrashSimulated:
            raise
        except Exception as rollback_exc:
            rb_code = getattr(rollback_exc, "code", None) or "ROLLBACK_FAILED"
            _mark_tx(config, tx_id, instance_id, now_ns, stage="ROLLBACK_FAILED",
                     outcome="BLOCKED_MANUAL_RECOVERY", reason_code="ROLLBACK_FAILED",
                     rollback_result="FAILED:" + rb_code, finished=False,
                     event_stage="ROLLBACK_FAILED", detail=rb_code)
            _mark_tx(config, tx_id, instance_id, now_ns, stage="BLOCKED_MANUAL_RECOVERY",
                     outcome="BLOCKED_MANUAL_RECOVERY", reason_code="ROLLBACK_FAILED",
                     rollback_result="FAILED:" + rb_code, finished=True,
                     event_stage="BLOCKED_MANUAL_RECOVERY", detail="ROLLBACK_FAILED")
            _block_manual_recovery(config, tx_id, instance_id, proxy_name, now_ns, "ROLLBACK_FAILED")
            return {"transaction_id": tx_id, "stage": "BLOCKED_MANUAL_RECOVERY",
                    "outcome": "BLOCKED_MANUAL_RECOVERY",
                    "reason_codes": [failure_code, "ROLLBACK_FAILED", "BLOCKED_MANUAL_RECOVERY"],
                    "backup_created": True, "rollback_result": "FAILED:" + rb_code,
                    "generation_advanced": False, "diff_paths": preview["diff_paths"],
                    "old_server": preview["old_server"], "old_port": preview["old_port"],
                    "new_server": preview["new_server"], "new_port": preview["new_port"],
                    "reload_ack_status": ack_status, "functional_delay_ms": delay_ms, "exit_code": 4}


def run_maintenance_transaction(config, now_ns=None, scout_executable=None, adapter=None,
                                crash_hook=None, recover=True):
    """One bounded transactional maintenance cycle (DRY_RUN or explicit AUTO_MAINTENANCE)."""
    if (config.schema_version != 2 or config.monitor is None or config.storage is None
            or config.maintenance is None or config.transaction is None):
        raise ConfigError("CONFIG_SCHEMA_VERSION", "transactional maintenance requires schema version 2 with maintenance and transaction sections")
    mcfg = config.maintenance
    if not mcfg.enabled:
        raise ConfigError("CONFIG_MODE_CONFLICT", "maintenance is disabled")
    if mcfg.mode not in ("DRY_RUN", "AUTO_MAINTENANCE"):
        raise ConfigError("CONFIG_MODE_CONFLICT", "maintenance run requires DRY_RUN or AUTO_MAINTENANCE mode")
    if not mcfg.active_checks_enabled:
        raise ConfigError("ACTIVE_CHECKS_NOT_ALLOWED", "active checks require explicit maintenance.active_checks_enabled=true")
    if mcfg.mode == "AUTO_MAINTENANCE" and not mcfg.auto_maintenance_enabled:
        raise ConfigError("CONFIG_AUTO_MAINTENANCE_NOT_AUTHORIZED", "AUTO_MAINTENANCE requires explicit auto_maintenance_enabled=true")
    exe = scout_executable or mcfg.scout_executable
    validate_executable(exe)
    if now_ns is None:
        now_ns = time.time_ns()
    now_ns = int(now_ns)
    deadline = time.monotonic() + float(getattr(mcfg, "cycle_time_budget_s", 480))
    if adapter is None:
        try:
            adapter = build_managed_adapter(config, allow_network=(mcfg.mode == "AUTO_MAINTENANCE"))
        except TransactionError as exc:
            report = _base_report(config, mcfg.mode, now_ns, "BLOCKED", 3)
            report["errors"].append({"code": exc.code, "message": exc.message})
            report["transaction"] = {
                "outcome": "BLOCKED",
                "stage": "PREFLIGHT",
                "reason_codes": [exc.code],
                "backup_created": False,
                "rollback_result": None,
                "generation_advanced": False,
            }
            return report
    parent = os.path.dirname(config.storage.lock_path)
    if parent and not os.path.isdir(parent):
        try:
            os.makedirs(parent, 0o700)
        except OSError:
            pass
    lock_fd = acquire_lock(config.storage.lock_path + ".maintenance")
    if lock_fd is None:
        report = _base_report(config, mcfg.mode, now_ns, "SKIPPED_OVERLAP", 0)
        report["warnings"].append({"code": "SKIPPED_OVERLAP", "message": "maintenance lock is held"})
        return report
    try:
        _ensure_db(config)
        if recover:
            rec = _recover_locked(config, now_ns, adapter, crash_hook)
            if rec:
                blocked = any(r["outcome"] == "BLOCKED_MANUAL_RECOVERY" for r in rec)
                outcome = "BLOCKED_MANUAL_RECOVERY" if blocked else "RECOVERED"
                report = _base_report(config, mcfg.mode, now_ns, outcome, 4 if blocked else 0)
                report["recovery"] = rec
                return report
        conn = _open_read(config)
        try:
            blocks = fetch_active_blocks(conn, config.instance_id, config.transaction.proxy_name)
        finally:
            close_db(conn)
        if blocks:
            report = _base_report(config, mcfg.mode, now_ns, "BLOCKED_MANUAL_RECOVERY", 4)
            report["errors"].append({"code": "BLOCKED_MANUAL_RECOVERY",
                                     "message": "automatic changes are blocked until manual recovery"})
            report["transaction"] = {"outcome": "BLOCKED_MANUAL_RECOVERY",
                                     "reason_codes": ["BLOCKED_MANUAL_RECOVERY"]}
            return report

        eval_data = _evaluate_cycle(config, now_ns, exe, deadline)
        gate = _check_gate(config, eval_data, now_ns)
        target_name = config.transaction.proxy_name
        target_res = gate["res"]

        if not gate["eligible"]:
            reasons = list(gate["reasons"])
            if mcfg.mode == "AUTO_MAINTENANCE":
                conn = _open_read(config)
                try:
                    recent = count_recent_auto_attempts(conn, config.instance_id, now_ns - 86400 * SEC)
                finally:
                    close_db(conn)
                if recent >= 1 and "DAILY_REPLACEMENT_LIMIT" not in reasons:
                    reasons.append("DAILY_REPLACEMENT_LIMIT")
            healthy_only = reasons and all(r in ("HEALTHY_NO_LATENCY_REPLACEMENT", "MAINTENANCE_NOT_CONFIRMED") for r in reasons)
            outcome = "NO_ACTION" if healthy_only else "BLOCKED"
            run_id, proxy_reports, overall = _persist_cycle(
                config, eval_data, now_ns, mcfg.mode,
                "DRY_RUN" if mcfg.mode == "DRY_RUN" else "AUTO_MAINTENANCE")
            report = _base_report(config, mcfg.mode, now_ns, outcome, 0 if outcome == "NO_ACTION" else 3)
            report.update({"run_id": run_id, "common_failure_guard": eval_data["common_guard"],
                           "proxies": proxy_reports, "overall_state": overall})
            report["transaction"] = {"outcome": outcome, "reason_codes": reasons}
            return report

        endpoint = gate["endpoint"]
        new_server, new_port = endpoint
        if mcfg.mode == "AUTO_MAINTENANCE":
            conn = _open_read(config)
            try:
                recent = count_recent_auto_attempts(conn, config.instance_id, now_ns - 86400 * SEC)
            finally:
                close_db(conn)
            if recent >= 1:
                reasons = ["DAILY_REPLACEMENT_LIMIT"]
                run_id, proxy_reports, overall = _persist_cycle(
                    config, eval_data, now_ns, mcfg.mode, "AUTO_MAINTENANCE")
                report = _base_report(config, mcfg.mode, now_ns, "BLOCKED", 3)
                report.update({"run_id": run_id, "common_failure_guard": eval_data["common_guard"],
                               "proxies": proxy_reports, "overall_state": overall})
                report["transaction"] = {"outcome": "BLOCKED", "reason_codes": reasons}
                return report

        try:
            preview = adapter.preview_endpoint(target_name, new_server, new_port)
        except TransactionError as exc:
            run_id, proxy_reports, overall = _persist_cycle(
                config, eval_data, now_ns, mcfg.mode,
                "DRY_RUN" if mcfg.mode == "DRY_RUN" else "AUTO_MAINTENANCE")
            report = _base_report(config, mcfg.mode, now_ns, "BLOCKED", 3)
            report.update({"run_id": run_id, "common_failure_guard": eval_data["common_guard"],
                           "proxies": proxy_reports, "overall_state": overall})
            report["transaction"] = {"outcome": "BLOCKED", "reason_codes": [exc.code]}
            return report

        if mcfg.mode == "DRY_RUN":
            conn = _open_write(config)
            try:
                with write_transaction(conn):
                    tx_id = create_transaction(
                        conn, config.instance_id, target_name, "DIRECT-WG", config.transaction.config_path,
                        preview["original_sha256"], preview["candidate_sha256"], preview["old_server"], preview["old_port"],
                        preview["new_server"], preview["new_port"], "DRY_RUN_VALIDATED", "DRY_RUN",
                        "DRY_RUN_VALIDATED", now_ns)
                    insert_journal_event(conn, tx_id, config.instance_id, now_ns, "DRY_RUN_VALIDATED",
                                         "diff=server,port")
                    update_transaction(conn, tx_id, now_ns, finished=True)
            finally:
                close_db(conn)
            run_id, proxy_reports, overall = _persist_cycle(
                config, eval_data, now_ns, "DRY_RUN", "DRY_RUN")
            report = _base_report(config, mcfg.mode, now_ns, "DRY_RUN_VALIDATED", 0)
            report.update({"run_id": run_id, "common_failure_guard": eval_data["common_guard"],
                           "proxies": proxy_reports, "overall_state": overall})
            report["transaction"] = {
                "transaction_id": tx_id, "stage": "DRY_RUN_VALIDATED", "outcome": "DRY_RUN_VALIDATED",
                "reason_codes": ["DRY_RUN_VALIDATED"], "diff_paths": preview["diff_paths"],
                "old_server": preview["old_server"], "old_port": preview["old_port"],
                "new_server": preview["new_server"], "new_port": preview["new_port"],
                "backup_created": False, "rollback_result": None, "generation_advanced": False,
            }
            return report

        # AUTO_MAINTENANCE execution.
        tx_result = _apply_transaction(
            config, now_ns, adapter, target_name, preview, crash_hook)
        outcome = tx_result["outcome"]
        target_state = {
            "proxy_name": target_name,
            "state": {
                "state": ("COOLDOWN" if outcome in ("COMMITTED", "ROLLED_BACK")
                          else ("BLOCKED_MANUAL_RECOVERY" if outcome == "BLOCKED_MANUAL_RECOVERY" else "UNKNOWN")),
                "state_since_ns": now_ns,
                "failure_start_ns": None,
                "failure_windows": 0,
                "recovery_start_ns": None,
                "recovery_successes": 0,
                "cooldown_until_ns": tx_result.get("cooldown_until_ns"),
                "reasons": (["REPLACEMENT_COMMITTED", "COOLDOWN_ACTIVE"] if outcome == "COMMITTED"
                            else (["REPLACEMENT_ROLLED_BACK", "COOLDOWN_ACTIVE"] if outcome == "ROLLED_BACK"
                                  else (["BLOCKED_MANUAL_RECOVERY", "ROLLBACK_FAILED"] if outcome == "BLOCKED_MANUAL_RECOVERY"
                                        else [tx_result["reason_codes"][0]]))),
            },
        }
        run_id, proxy_reports, overall = _persist_cycle(
            config, eval_data, now_ns, "AUTO_MAINTENANCE", "AUTO_MAINTENANCE", target_override=target_state)
        tx_result.pop("cooldown_until_ns", None)
        report = _base_report(config, mcfg.mode, now_ns, outcome, tx_result.pop("exit_code"))
        report.update({"run_id": run_id, "common_failure_guard": eval_data["common_guard"],
                       "proxies": proxy_reports, "overall_state": overall, "transaction": tx_result})
        return report
    finally:
        release_lock(lock_fd)


def render_transaction_json(report):
    return json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True)


def render_transaction_human(report):
    lines = ["WEM Maintenance %s  Mode: %s  NOT PRODUCTION QUALIFIED" % (
        report.get("version", "?"), report.get("mode", "?"))]
    lines.append("Generated: %s   Outcome: %s   Run: %s" % (
        report.get("generated_at", "?"), report.get("outcome", "-"), report.get("run_id", "-")))
    tx = report.get("transaction")
    if isinstance(tx, dict):
        lines.append("Transaction: stage=%s outcome=%s reasons=%s" % (
            tx.get("stage", "-"), tx.get("outcome", "-"),
            ",".join(tx.get("reason_codes") or []) or "-"))
        if tx.get("diff_paths"):
            lines.append("  diff: %s" % ", ".join(tx["diff_paths"]))
    for r in report.get("recovery") or []:
        lines.append("Recovery tx=%s stage_before=%s outcome=%s reasons=%s" % (
            r.get("transaction_id"), r.get("stage_before"), r.get("outcome"),
            ",".join(r.get("reason_codes") or [])))
    guard = report.get("common_failure_guard") or {}
    if guard:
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
    lines.append("Automatic changes: %s   Plan apply allowed: false   Production qualified: false" % (
        "ENABLED_EXPLICIT" if report.get("automatic_changes_allowed") else "DISABLED"))
    return "\n".join(lines)
