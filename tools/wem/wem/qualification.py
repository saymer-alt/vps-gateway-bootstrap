"""Isolated, bounded, read-only Scout qualification path (QUALIFICATION_ONLY).

This module deliberately has no transaction, broker, Mihomo apply, YAML or
generation-mutation imports. It uses a dedicated config/DB/lock and returns a
diagnostic plan that can never be applied.
"""
import hashlib
import json
import os
import stat
import time
from datetime import datetime, timezone

from .config import ConfigError, load_config
from .maintenance import (
    rank_suitable_candidates,
    reject_current_endpoint_candidates,
)
from .models import ScoutError, TOOL_VERSION
from .scout_adapter import normalize_version
from .scout_runner import (
    candidate_id_for,
    run_scout_discover,
    run_scout_verify,
    split_target,
    validate_executable,
)
from .storage import (
    acquire_lock,
    close_db,
    insert_active_verification,
    insert_maintenance_run,
    open_db,
    release_lock,
    upsert_candidate,
    write_transaction,
)

SEC = 1000000000
FORBIDDEN_QUALIFICATION_ROOTS = tuple(
    os.path.join(*parts) for parts in (
        ("/", "etc", "wem"),
        ("/", "var", "lib", "wem"),
        ("/", "var", "lib", "wem-broker"),
        ("/", "etc", "mihomo"),
        ("/", "run", "wem"),
        ("/", "opt", "wem"),
    )
)


class _BudgetStop(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


class _Budget:
    def __init__(self, qcfg, clock=time.monotonic):
        self.qcfg = qcfg
        self.clock = clock
        self.deadline = clock() + float(qcfg.cycle_time_budget_s)
        self.subprocesses = 0
        self.discovery_subprocesses = 0
        self.verification_subprocesses = 0

    def consume(self, kind):
        if self.subprocesses >= self.qcfg.max_subprocesses:
            raise _BudgetStop("SUBPROCESS_BUDGET_EXHAUSTED")
        remaining = self.deadline - self.clock()
        if remaining <= 0:
            raise _BudgetStop("CYCLE_TIME_BUDGET_EXHAUSTED")
        timeout = min(float(self.qcfg.process_timeout_s), remaining)
        if timeout <= 0:
            raise _BudgetStop("CYCLE_TIME_BUDGET_EXHAUSTED")
        self.subprocesses += 1
        if kind == "discovery":
            self.discovery_subprocesses += 1
        else:
            self.verification_subprocesses += 1
        return timeout

    def as_dict(self):
        q = self.qcfg
        return {
            "max_targets": q.max_targets,
            "max_ports": q.max_ports,
            "max_subprocesses": q.max_subprocesses,
            "max_candidates": q.max_candidates,
            "max_verification_candidates": q.max_verification_candidates,
            "max_repeats": q.max_repeats,
            "request_timeout_s": q.request_timeout_s,
            "process_timeout_s": q.process_timeout_s,
            "cycle_time_budget_s": q.cycle_time_budget_s,
            "subprocesses_used": self.subprocesses,
            "discovery_subprocesses": self.discovery_subprocesses,
            "verification_subprocesses": self.verification_subprocesses,
        }


def _iso_utc(ns):
    seconds, rem = divmod(int(ns), SEC)
    text = datetime.fromtimestamp(seconds, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    if rem:
        text += ".%09d" % rem
    return text + "Z"


def _check_no_symlink(path, code="QUALIFICATION_SYMLINK"):
    p = os.path.abspath(path)
    while True:
        if os.path.islink(p):
            raise ConfigError(code, "qualification path must not contain symlinks")
        parent = os.path.dirname(p)
        if parent == p:
            break
        p = parent


def _under(path, root):
    path = os.path.realpath(path)
    root = os.path.realpath(root)
    return path == root or path.startswith(root + os.sep)


def _resolve_current_endpoint(config):
    q = config.qualification
    matches = [e for e in config.allowlist if e.name == q.proxy_name]
    if len(matches) != 1:
        raise ConfigError("CONFIG_QUALIFICATION_TARGET", "qualification target allowlist entry is missing")
    current = q.current_endpoint or matches[0].active_endpoint
    if not current:
        raise ConfigError("QUALIFICATION_CURRENT_ENDPOINT_REQUIRED", "qualification requires a current endpoint")
    try:
        _, _, canonical = split_target(current)
    except ScoutError:
        raise ConfigError("QUALIFICATION_CURRENT_ENDPOINT_INVALID", "qualification current endpoint is invalid") from None
    return matches[0], canonical


def validate_qualification_isolation(config, config_path=None, production_config_path=None):
    """Fail-closed validation of config, dedicated storage directory and path identity."""
    if config.schema_version != 2 or config.qualification is None or config.storage is None or config.maintenance is None:
        raise ConfigError("QUALIFICATION_CONFIG_REQUIRED", "scout qualify requires a schema v2 qualification config with maintenance and storage")
    if config.transaction is not None:
        raise ConfigError("QUALIFICATION_TRANSACTION_FORBIDDEN", "qualification config must not contain a transaction section")
    mcfg = config.maintenance
    if mcfg.mode != "DRY_RUN" or mcfg.auto_maintenance_enabled:
        raise ConfigError("QUALIFICATION_MODE_CONFLICT", "qualification requires DRY_RUN and auto_maintenance_enabled=false")
    if config.mihomo.mode != "mock" or config.mihomo.secret_ref_type != "none":
        raise ConfigError("QUALIFICATION_CONFIG_NOT_ISOLATED", "qualification config must use mock Mihomo mode and secret_ref none")
    if normalize_version(config.scout.expected_version) != "0.19.0":
        raise ConfigError("SCOUT_VERSION_INCOMPATIBLE", "qualification requires Scout expected_version 0.19.0")
    if not isinstance(config.instance_id, str) or not config.instance_id:
        raise ConfigError("QUALIFICATION_INSTANCE_REQUIRED", "qualification instance_id is required")

    prod = None
    prod_real = None
    if production_config_path:
        _check_no_symlink(production_config_path)
        prod_real = os.path.realpath(production_config_path)
        if config_path is not None and os.path.realpath(config_path) == prod_real:
            raise ConfigError("QUALIFICATION_PRODUCTION_COLLISION", "qualification config must not be the production config")
        try:
            prod = load_config(production_config_path)
        except ConfigError as exc:
            raise ConfigError("QUALIFICATION_PRODUCTION_CONFIG_INVALID", exc.message) from None
        if prod.instance_id == config.instance_id:
            raise ConfigError("QUALIFICATION_INSTANCE_COLLISION", "qualification instance_id must not equal production instance_id")
    if config_path is not None:
        _check_no_symlink(config_path)
        if prod_real is not None and os.path.realpath(config_path) == prod_real:
            raise ConfigError("QUALIFICATION_PRODUCTION_COLLISION", "qualification config must not be the production config")

    db_path = config.storage.db_path
    lock_path = config.storage.lock_path
    if not isinstance(db_path, str) or not isinstance(lock_path, str):
        raise ConfigError("QUALIFICATION_STORAGE_INVALID", "qualification storage paths are invalid")
    db_abs = os.path.abspath(db_path)
    lock_abs = os.path.abspath(lock_path)
    if db_abs == lock_abs:
        raise ConfigError("QUALIFICATION_STORAGE_INVALID", "qualification database and lock must differ")
    qual_dir = os.path.dirname(db_abs)
    if os.path.dirname(lock_abs) != qual_dir:
        raise ConfigError("QUALIFICATION_STORAGE_INVALID", "qualification database and lock must share one dedicated directory")
    _check_no_symlink(qual_dir)
    for forbidden in FORBIDDEN_QUALIFICATION_ROOTS:
        if _under(qual_dir, forbidden):
            raise ConfigError("QUALIFICATION_PRODUCTION_COLLISION", "qualification directory is inside a production path")
    if prod is not None and prod.storage is not None:
        prod_db = os.path.realpath(prod.storage.db_path)
        prod_lock = os.path.realpath(prod.storage.lock_path)
        qual_real_check = os.path.realpath(qual_dir)
        if (qual_real_check == os.path.dirname(prod_db)
                or qual_real_check == os.path.dirname(prod_lock)):
            raise ConfigError("QUALIFICATION_PRODUCTION_COLLISION", "qualification directory collides with production state directory")
        if os.path.realpath(db_abs) == prod_db or os.path.realpath(lock_abs) == prod_lock:
            raise ConfigError("QUALIFICATION_PRODUCTION_COLLISION", "qualification storage collides with production state")

    if os.path.lexists(qual_dir):
        st = os.lstat(qual_dir)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise ConfigError("QUALIFICATION_DIRECTORY_UNSAFE", "qualification directory must be a real directory")
        if st.st_uid != os.geteuid() or (stat.S_IMODE(st.st_mode) & 0o077):
            raise ConfigError("QUALIFICATION_DIRECTORY_UNSAFE", "qualification directory must be owned by the operator with mode 0700")
    else:
        try:
            os.makedirs(qual_dir, mode=0o700, exist_ok=False)
        except OSError:
            raise ConfigError("QUALIFICATION_DIRECTORY_UNSAFE", "cannot create dedicated qualification directory") from None
        st = os.lstat(qual_dir)
        if st.st_uid != os.geteuid() or (stat.S_IMODE(st.st_mode) & 0o077):
            raise ConfigError("QUALIFICATION_DIRECTORY_UNSAFE", "qualification directory permissions are unsafe")

    real_qual_dir = os.path.realpath(qual_dir)
    if real_qual_dir != os.path.normpath(qual_dir):
        raise ConfigError("QUALIFICATION_SYMLINK", "qualification directory resolves through a symlink")
    for label, path in (("storage.db_path", db_abs), ("storage.lock_path", lock_abs)):
        _check_no_symlink(path)
        if os.path.islink(path):
            raise ConfigError("QUALIFICATION_SYMLINK", label + " must not be a symlink")
        if os.path.lexists(path):
            raise ConfigError("QUALIFICATION_STORAGE_EXISTS", label + " must not exist before a qualification run")
        if os.path.realpath(os.path.dirname(path)) != real_qual_dir:
            raise ConfigError("QUALIFICATION_SYMLINK", label + " parent resolves outside the qualification directory")

    entry, current_canonical = _resolve_current_endpoint(config)
    return {
        "qualification_dir": real_qual_dir,
        "db_path": db_abs,
        "lock_path": lock_abs,
        "target_entry": entry,
        "current_endpoint": current_canonical,
        "production_config_path": prod_real,
    }


def _candidate_record(config, entry, qcfg, canonical, now_ns, qualification, suitability, reasons, attempts=0, successes=0, failures=0):
    cid = candidate_id_for(config.instance_id, entry.profile, entry.transport, entry.path_kind, "wg", canonical)
    return {
        "candidate_id": cid, "instance_id": config.instance_id, "profile": entry.profile,
        "transport": entry.transport, "path_kind": entry.path_kind, "proto": "wg", "source": "scout",
        "first_seen_ns": now_ns, "last_seen_ns": now_ns, "fresh_until_ns": now_ns + qcfg.cycle_time_budget_s * SEC,
        "last_verified_ns": now_ns if attempts else None,
        "verification_attempts": attempts, "verification_successes": successes,
        "verification_failures": failures, "qualification": qualification, "suitability": suitability,
        "reasons": list(reasons), "reasons_json": json.dumps(list(reasons), sort_keys=True),
        "generation_ref": None, "updated_at_ns": now_ns, "endpoint": canonical,
    }


def _persist_qualification(config, outcome, now_ns, candidates, active_records):
    conn = open_db(config.storage.db_path, readonly=False, create_parent=False)
    try:
        with write_transaction(conn):
            fp = hashlib.sha256(json.dumps({
                "instance_id": config.instance_id,
                "targets": list(config.qualification.targets),
                "ports": list(config.qualification.ports),
            }, sort_keys=True).encode("utf-8")).hexdigest()[:24]
            run_id = insert_maintenance_run(conn, now_ns, now_ns, outcome, "QUALIFICATION_ONLY", fp, None)
            for rec in active_records:
                insert_active_verification(
                    conn, run_id, config.instance_id, None, rec["candidate_id"], None,
                    rec["observed_at_ns"], "maintenance.active.candidate", "candidate",
                    rec["profile"], rec["attempts_total"], rec["attempts_success"],
                    rec["success"], rec["reason_code"], rec["reason_code"],
                )
            for c in candidates.values():
                upsert_candidate(conn, c)
    finally:
        close_db(conn)


def run_qualification(config, config_path, production_config_path=None, scout_executable=None, now_ns=None):
    """Run the isolated bounded qualification; never touches production or applies anything."""
    iso = validate_qualification_isolation(config, config_path, production_config_path)
    qcfg = config.qualification
    mcfg = config.maintenance
    entry = iso["target_entry"]
    current_canonical = iso["current_endpoint"]
    exe = scout_executable or mcfg.scout_executable
    validate_executable(exe)
    if now_ns is None:
        now_ns = time.time_ns()
    now_ns = int(now_ns)
    budget = _Budget(qcfg)
    lock_fd = acquire_lock(iso["lock_path"])
    if lock_fd is None:
        return {
            "schema_version": 2, "tool": "wem", "version": TOOL_VERSION,
            "mode": "QUALIFICATION_ONLY", "qualification_only": True,
            "generated_at": _iso_utc(now_ns), "outcome": "BLOCKED",
            "exit_code": 3, "plan_apply_allowed": False,
            "automatic_changes_allowed": False, "production_qualified": False,
            "reason_codes": ["QUALIFICATION_LOCK_BUSY"], "plan": None,
            "candidates": [], "budget": budget.as_dict(), "warnings": [],
            "errors": [{"code": "QUALIFICATION_LOCK_BUSY"}],
        }
    try:
        # Initialize the dedicated DB schema before any Scout subprocess; immediately close it.
        init_conn = open_db(iso["db_path"], readonly=False, create_parent=False)
        close_db(init_conn)

        candidates = {}
        active_records = []
        plan_reasons = []
        blocked_reason = None
        discovered_working = []
        seen_discovered = set()
        for port in qcfg.ports:
            try:
                timeout = budget.consume("discovery")
            except _BudgetStop as exc:
                blocked_reason = exc.code
                break
            try:
                result = run_scout_discover(
                    exe, timeout, mcfg.scout_max_stdout_bytes, mcfg.scout_max_stderr_bytes,
                    qcfg.max_candidates, retries=0, request_timeout_s=qcfg.request_timeout_s,
                    account_file=mcfg.scout_account_file, stream_json=mcfg.scout_stream_json,
                    target_ips=list(qcfg.targets), target_port=port,
                )
            except ScoutError as exc:
                blocked_reason = exc.code
                break
            if result.get("proto") != "wg":
                blocked_reason = "TRANSPORT_INCOMPATIBLE"
                break
            for ep in result.get("working", []):
                canonical = ep.get("canonical_endpoint")
                if not canonical or canonical in seen_discovered:
                    continue
                seen_discovered.add(canonical)
                discovered_working.append(canonical)

        # The explicit target list is an enforced budget; cap the merged result.
        if len(discovered_working) > qcfg.max_candidates:
            plan_reasons.append("CANDIDATE_BUDGET_TRUNCATED")
            discovered_working = discovered_working[:qcfg.max_candidates]

        verified_considered = 0
        for canonical in discovered_working:
            if blocked_reason:
                break
            cid = candidate_id_for(config.instance_id, entry.profile, entry.transport, entry.path_kind, "wg", canonical)
            if cid in candidates:
                continue
            if canonical == current_canonical:
                candidates[cid] = _candidate_record(
                    config, entry, qcfg, canonical, now_ns, "SCOUT_CANDIDATE", "REJECTED",
                    ["CURRENT_ENDPOINT"], 0, 0, 0)
                if "CURRENT_ENDPOINT" not in plan_reasons:
                    plan_reasons.append("CURRENT_ENDPOINT")
                continue
            if verified_considered >= qcfg.max_verification_candidates:
                candidates[cid] = _candidate_record(
                    config, entry, qcfg, canonical, now_ns, "SCOUT_CANDIDATE", "REJECTED",
                    ["VERIFICATION_CANDIDATE_LIMIT"], 0, 0, 0)
                if "VERIFICATION_CANDIDATE_LIMIT" not in plan_reasons:
                    plan_reasons.append("VERIFICATION_CANDIDATE_LIMIT")
                continue
            verified_considered += 1
            target_ip, target_port, canonical_target = split_target(canonical)
            successes = 0
            attempts_done = 0
            available = True
            error_code = None
            for _ in range(qcfg.max_repeats):
                try:
                    timeout = budget.consume("verification")
                except _BudgetStop as exc:
                    available = False
                    blocked_reason = exc.code
                    error_code = exc.code
                    break
                try:
                    verdict = run_scout_verify(
                        exe, target_ip, target_port, canonical_target, timeout,
                        mcfg.scout_max_stdout_bytes, mcfg.scout_max_stderr_bytes,
                        request_timeout_s=qcfg.request_timeout_s,
                        account_file=mcfg.scout_account_file,
                        stream_json=mcfg.scout_stream_json,
                    )
                    attempts_done += 1
                    if verdict.get("success"):
                        successes += 1
                except ScoutError as exc:
                    available = False
                    error_code = exc.code
                    break
            attempts = qcfg.max_repeats
            if not available:
                qual, suit = "SCOUT_CANDIDATE", "REJECTED"
                reasons = [error_code or "SCOUT_PROCESS_ERROR"]
            elif attempts > 0 and successes == attempts:
                qual, suit = "TUNNEL_VERIFIED", "SUITABLE"
                reasons = ["REPEATED_TUNNEL_VERIFICATION_PASSED"]
            else:
                qual, suit = "SCOUT_CANDIDATE", "REJECTED"
                reasons = ["TUNNEL_VERIFICATION_FAILED"]
            candidates[cid] = _candidate_record(
                config, entry, qcfg, canonical, now_ns, qual, suit, reasons,
                attempts, successes, attempts - successes if available else 0)
            active_records.append({
                "candidate_id": cid, "profile": entry.profile, "observed_at_ns": now_ns,
                "attempts_total": attempts, "attempts_success": successes,
                "success": 1 if available and attempts > 0 and successes == attempts else 0,
                "reason_code": reasons[0], "attempts_done": attempts_done,
            })

        # Cached-candidate guard (fresh isolated DB normally has none; keep shared behavior).
        reject_current_endpoint_candidates(candidates, current_canonical, now_ns)
        suitable = rank_suitable_candidates(candidates, entry, qcfg.max_repeats, current_canonical)
        if blocked_reason:
            outcome = "BLOCKED"
            plan = {
                "status": "BLOCKED", "mode": "QUALIFICATION_ONLY", "qualification_only": True,
                "plan_apply_allowed": False, "automatic_changes_allowed": False,
                "production_qualified": False, "candidate_id": None,
                "reason_codes": [blocked_reason] + [r for r in plan_reasons if r != blocked_reason],
            }
            exit_code = 3
        elif suitable:
            chosen = suitable[0]
            outcome = "PLAN_READY_QUALIFICATION_ONLY"
            plan = {
                "status": "PLAN_READY", "mode": "QUALIFICATION_ONLY", "qualification_only": True,
                "plan_apply_allowed": False, "automatic_changes_allowed": False,
                "production_qualified": False, "candidate_id": chosen["candidate_id"],
                "qualification": chosen["qualification"], "suitability": chosen["suitability"],
                "reason_codes": ["QUALIFICATION_REPLACEMENT_PLAN_READY"],
                "evidence_refs": ["candidate:%s" % chosen["candidate_id"]],
            }
            exit_code = 0
        else:
            outcome = "NO_ACTION"
            reasons = ["NO_SUITABLE_CANDIDATE"] + [r for r in plan_reasons if r != "NO_SUITABLE_CANDIDATE"]
            if not reasons:
                reasons = ["NO_SUITABLE_CANDIDATE"]
            plan = {
                "status": "NO_ACTION", "mode": "QUALIFICATION_ONLY", "qualification_only": True,
                "plan_apply_allowed": False, "automatic_changes_allowed": False,
                "production_qualified": False, "candidate_id": None,
                "reason_codes": reasons,
            }
            exit_code = 0

        _persist_qualification(config, outcome, now_ns, candidates, active_records)
        report = {
            "schema_version": 2, "tool": "wem", "version": TOOL_VERSION,
            "mode": "QUALIFICATION_ONLY", "qualification_only": True,
            "generated_at": _iso_utc(now_ns), "instance_id": config.instance_id,
            "outcome": outcome, "exit_code": exit_code,
            "plan_apply_allowed": False, "automatic_changes_allowed": False,
            "production_qualified": False,
            "target_proxy": entry.name, "current_endpoint": current_canonical,
            "budget": budget.as_dict(),
            "discovery": {
                "ports": list(qcfg.ports), "target_count": len(qcfg.targets),
                "working_count": len(discovered_working),
            },
            "plan": plan,
            "candidates": [
                {k: c.get(k) for k in (
                    "candidate_id", "endpoint", "qualification", "suitability", "reasons",
                    "verification_attempts", "verification_successes", "verification_failures",
                    "source", "fresh_until_ns")}
                for c in sorted(candidates.values(), key=lambda x: x["candidate_id"])
            ],
            "active_verifications": active_records,
            "warnings": list(plan_reasons),
            "errors": [{"code": blocked_reason}] if blocked_reason else [],
        }
        return report
    finally:
        release_lock(lock_fd)


def render_qualification_json(report):
    return json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True)


def render_qualification_human(report):
    lines = ["WEM Scout Qualification %s  Mode: %s  NOT PRODUCTION QUALIFIED" % (
        report.get("version", "?"), report.get("mode", "QUALIFICATION_ONLY"))]
    lines.append("Outcome: %s   Exit: %s" % (report.get("outcome", "?"), report.get("exit_code", "?")))
    if report.get("plan"):
        lines.append("Plan: %s candidate=%s reasons=%s" % (
            report["plan"].get("status"), report["plan"].get("candidate_id") or "none",
            ",".join(report["plan"].get("reason_codes") or [])))
    lines.append("Apply allowed: false   Automatic changes allowed: false   Production qualified: false")
    return "\n".join(lines)
