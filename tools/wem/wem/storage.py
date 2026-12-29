"""SQLite storage for WEM MVP-2 (stdlib sqlite3, schema v1, WAL, bounded retention)."""
import os
import sqlite3
from contextlib import contextmanager

from .models import StorageError

SCHEMA_VERSION = 3
BUSY_TIMEOUT_MS = 5000
RETENTION_CLEANUP_INTERVAL_NS = 24 * 3600 * 1000000000

SCHEMA_SQL = """
CREATE TABLE meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE TABLE monitor_runs (
  run_id INTEGER PRIMARY KEY AUTOINCREMENT,
  started_at_ns INTEGER NOT NULL,
  finished_at_ns INTEGER,
  outcome TEXT NOT NULL,
  api_status TEXT NOT NULL,
  mihomo_version TEXT,
  error_code TEXT,
  error_detail_redacted TEXT,
  observations_seen INTEGER,
  observations_new INTEGER,
  config_fingerprint TEXT
);
CREATE TABLE proxy_generations (
  generation_uid INTEGER PRIMARY KEY AUTOINCREMENT,
  instance_id TEXT NOT NULL,
  proxy_name TEXT NOT NULL,
  generation_id TEXT,
  generation_source TEXT NOT NULL CHECK (generation_source IN ('operator_config','unknown')),
  profile TEXT NOT NULL,
  transport TEXT NOT NULL,
  path_kind TEXT NOT NULL,
  started_at_ns INTEGER NOT NULL,
  ended_at_ns INTEGER,
  boundary_cutoff_ns INTEGER,
  active INTEGER NOT NULL DEFAULT 1
);
CREATE UNIQUE INDEX ux_gen_active
  ON proxy_generations(instance_id, proxy_name) WHERE active = 1;
CREATE INDEX ix_gen_lookup
  ON proxy_generations(instance_id, proxy_name, generation_id);
CREATE TABLE observations (
  obs_uid INTEGER PRIMARY KEY AUTOINCREMENT,
  obs_key TEXT NOT NULL UNIQUE,
  run_id INTEGER NOT NULL REFERENCES monitor_runs(run_id),
  generation_uid INTEGER NOT NULL REFERENCES proxy_generations(generation_uid),
  instance_id TEXT NOT NULL,
  proxy_name TEXT NOT NULL,
  source TEXT NOT NULL CHECK (source = 'mihomo_history'),
  observed_at_ns INTEGER NOT NULL,
  delay_ms INTEGER NOT NULL CHECK (delay_ms >= 0),
  success INTEGER NOT NULL CHECK (success IN (0,1)),
  series TEXT NOT NULL CHECK (series IN ('main','extra')),
  test_url_digest TEXT
);
CREATE INDEX ix_obs_proxy_time
  ON observations(instance_id, proxy_name, observed_at_ns);
CREATE INDEX ix_obs_generation_time
  ON observations(generation_uid, observed_at_ns);
CREATE TABLE api_failures (
  failure_id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id INTEGER NOT NULL REFERENCES monitor_runs(run_id),
  at_ns INTEGER NOT NULL,
  endpoint TEXT NOT NULL CHECK (endpoint IN ('version','proxies','proxy')),
  http_status INTEGER,
  error_code TEXT NOT NULL,
  detail_redacted TEXT
);
CREATE TABLE observation_gaps (
  gap_id INTEGER PRIMARY KEY AUTOINCREMENT,
  instance_id TEXT NOT NULL,
  proxy_name TEXT NOT NULL,
  generation_uid INTEGER REFERENCES proxy_generations(generation_uid),
  run_id INTEGER REFERENCES monitor_runs(run_id),
  gap_start_ns INTEGER NOT NULL,
  gap_end_ns INTEGER NOT NULL,
  detected_at_ns INTEGER NOT NULL,
  reason TEXT NOT NULL
);
CREATE TABLE selected_exit_changes (
  change_id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id INTEGER NOT NULL REFERENCES monitor_runs(run_id),
  group_name TEXT NOT NULL,
  previous_selected TEXT,
  new_selected TEXT NOT NULL,
  changed_at_ns INTEGER NOT NULL
);
CREATE TABLE observation_conflicts (
  conflict_id INTEGER PRIMARY KEY AUTOINCREMENT,
  obs_key TEXT NOT NULL,
  run_id INTEGER NOT NULL REFERENCES monitor_runs(run_id),
  existing_delay_ms INTEGER NOT NULL,
  incoming_delay_ms INTEGER NOT NULL,
  detected_at_ns INTEGER NOT NULL
);
CREATE TABLE run_group_state (
  run_id INTEGER NOT NULL REFERENCES monitor_runs(run_id),
  group_name TEXT NOT NULL,
  selected TEXT,
  fixed TEXT,
  test_url_digest TEXT,
  reserve_state TEXT NOT NULL,
  members_total INTEGER NOT NULL,
  members_available INTEGER NOT NULL,
  observed_at_ns INTEGER NOT NULL,
  PRIMARY KEY (run_id, group_name)
);
"""

V2_TABLES_SQL = """
CREATE TABLE IF NOT EXISTS maintenance_runs (
  run_id INTEGER PRIMARY KEY AUTOINCREMENT,
  started_at_ns INTEGER NOT NULL,
  finished_at_ns INTEGER,
  outcome TEXT NOT NULL,
  mode TEXT NOT NULL,
  config_fingerprint TEXT,
  summary_redacted TEXT
);
CREATE TABLE IF NOT EXISTS maintenance_state (
  instance_id TEXT NOT NULL,
  proxy_name TEXT NOT NULL,
  state TEXT NOT NULL,
  state_since_ns INTEGER NOT NULL,
  failure_start_ns INTEGER,
  failure_windows INTEGER NOT NULL DEFAULT 0,
  recovery_start_ns INTEGER,
  recovery_successes INTEGER NOT NULL DEFAULT 0,
  cooldown_until_ns INTEGER,
  last_eval_ns INTEGER,
  reasons_json TEXT,
  PRIMARY KEY (instance_id, proxy_name)
);
CREATE TABLE IF NOT EXISTS active_verifications (
  verification_id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id INTEGER NOT NULL REFERENCES maintenance_runs(run_id),
  instance_id TEXT NOT NULL,
  proxy_name TEXT,
  candidate_id TEXT,
  generation_uid INTEGER,
  observed_at_ns INTEGER NOT NULL,
  source TEXT NOT NULL CHECK (source IN ('maintenance.active.current','maintenance.active.candidate','maintenance.discovery')),
  check_kind TEXT NOT NULL CHECK (check_kind IN ('current','candidate','discovery')),
  profile TEXT NOT NULL,
  attempts_total INTEGER NOT NULL,
  attempts_success INTEGER NOT NULL,
  success INTEGER NOT NULL CHECK (success IN (0,1)),
  reason_code TEXT,
  detail_redacted TEXT
);
CREATE INDEX IF NOT EXISTS ix_active_verifications_instance_time ON active_verifications(instance_id, observed_at_ns);
CREATE TABLE IF NOT EXISTS candidates (
  candidate_id TEXT PRIMARY KEY,
  instance_id TEXT NOT NULL,
  profile TEXT NOT NULL,
  transport TEXT NOT NULL,
  path_kind TEXT NOT NULL,
  proto TEXT NOT NULL,
  source TEXT NOT NULL,
  first_seen_ns INTEGER NOT NULL,
  last_seen_ns INTEGER NOT NULL,
  fresh_until_ns INTEGER NOT NULL,
  last_verified_ns INTEGER,
  verification_attempts INTEGER NOT NULL DEFAULT 0,
  verification_successes INTEGER NOT NULL DEFAULT 0,
  verification_failures INTEGER NOT NULL DEFAULT 0,
  qualification TEXT NOT NULL,
  suitability TEXT NOT NULL,
  reasons_json TEXT,
  generation_ref INTEGER,
  updated_at_ns INTEGER NOT NULL,
  endpoint TEXT
);
CREATE INDEX IF NOT EXISTS ix_candidates_instance_profile ON candidates(instance_id, profile, updated_at_ns);
"""

V3_TABLES_SQL = """
CREATE TABLE IF NOT EXISTS maintenance_transactions (
  transaction_id INTEGER PRIMARY KEY AUTOINCREMENT,
  instance_id TEXT NOT NULL,
  proxy_name TEXT NOT NULL,
  profile TEXT NOT NULL,
  config_path TEXT NOT NULL,
  backup_path TEXT,
  backup_sha256 TEXT,
  original_sha256 TEXT NOT NULL,
  candidate_sha256 TEXT,
  old_server TEXT,
  old_port INTEGER,
  new_server TEXT,
  new_port INTEGER,
  stage TEXT NOT NULL CHECK (stage IN (
    'PREPARED','APPLYING','APPLIED','VERIFYING','ROLLING_BACK',
    'COMMITTED','ROLLED_BACK','ABORTED','ROLLBACK_FAILED',
    'BLOCKED_MANUAL_RECOVERY','DRY_RUN_VALIDATED'
  )),
  outcome TEXT,
  reason_code TEXT,
  rollback_result TEXT,
  started_ns INTEGER NOT NULL,
  updated_ns INTEGER NOT NULL,
  finished_ns INTEGER
);
CREATE INDEX IF NOT EXISTS ix_transactions_instance_stage
  ON maintenance_transactions(instance_id, stage, started_ns);
CREATE TABLE IF NOT EXISTS transaction_journal_events (
  event_id INTEGER PRIMARY KEY AUTOINCREMENT,
  transaction_id INTEGER REFERENCES maintenance_transactions(transaction_id),
  instance_id TEXT NOT NULL,
  at_ns INTEGER NOT NULL,
  stage TEXT NOT NULL,
  detail_redacted TEXT
);
CREATE INDEX IF NOT EXISTS ix_journal_events_tx
  ON transaction_journal_events(transaction_id, event_id);
CREATE TABLE IF NOT EXISTS automation_blocks (
  instance_id TEXT NOT NULL,
  proxy_name TEXT NOT NULL,
  block_code TEXT NOT NULL,
  reason_redacted TEXT,
  since_ns INTEGER NOT NULL,
  active INTEGER NOT NULL DEFAULT 1,
  cleared_at_ns INTEGER,
  PRIMARY KEY (instance_id, proxy_name, block_code)
);
"""
SCHEMA_FULL_SQL = SCHEMA_SQL + V2_TABLES_SQL + V3_TABLES_SQL


def _execute_statements(conn, sql):
    for stmt in [s.strip() for s in sql.split(";") if s.strip()]:
        conn.execute(stmt)


def _ensure_candidates_endpoint(conn):
    cols = {row[1] for row in conn.execute("PRAGMA table_info(candidates)").fetchall()}
    if "endpoint" not in cols:
        conn.execute("ALTER TABLE candidates ADD COLUMN endpoint TEXT")


def _is_symlink(path):
    try:
        return os.path.islink(path)
    except OSError:
        return True


def _secure_file(path):
    try:
        if os.path.exists(path) and not os.path.islink(path):
            os.chmod(path, 0o600)
    except OSError:
        raise StorageError("STORAGE_PERMISSIONS", "cannot secure database file permissions")


def _secure_db_files(db_path):
    for suffix in ("", "-wal", "-shm"):
        path = db_path + suffix
        if os.path.exists(path):
            _secure_file(path)


def open_db(db_path, readonly=False, create_parent=False):
    if not isinstance(db_path, str) or not db_path:
        raise StorageError("STORAGE_ERROR", "database path is empty")
    if _is_symlink(db_path):
        raise StorageError("STORAGE_SYMLINK", "database path must not be a symlink")
    parent = os.path.dirname(db_path) or "."
    if create_parent and not os.path.isdir(parent):
        try:
            os.makedirs(parent, 0o700)
        except OSError:
            raise StorageError("STORAGE_ERROR", "cannot create state directory") from None
    if readonly and not os.path.isfile(db_path):
        raise StorageError("STORAGE_NOT_INITIALIZED", "database is not initialized")
    conn = None
    old_umask = os.umask(0o077)
    try:
        if not readonly and not os.path.exists(db_path):
            flags = os.O_CREAT | os.O_RDWR
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            try:
                fd = os.open(db_path, flags, 0o600)
                os.close(fd)
            except OSError as exc:
                if getattr(exc, "errno", None) == getattr(os, "ELOOP", 40):
                    raise StorageError("STORAGE_SYMLINK", "database path must not be a symlink") from None
                raise StorageError("STORAGE_ERROR", "cannot create database file") from None
        try:
            conn = sqlite3.connect(db_path, timeout=BUSY_TIMEOUT_MS / 1000.0, isolation_level=None)
        except sqlite3.Error:
            raise StorageError("STORAGE_ERROR", "cannot open database") from None
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute("PRAGMA busy_timeout = %d" % BUSY_TIMEOUT_MS)
            if not readonly:
                conn.execute("PRAGMA journal_mode = WAL")
                conn.execute("PRAGMA synchronous = FULL")
            else:
                conn.execute("PRAGMA query_only = ON")
        except sqlite3.Error:
            raise StorageError("STORAGE_ERROR", "cannot configure database") from None
        try:
            check = conn.execute("PRAGMA quick_check").fetchone()
        except sqlite3.Error:
            raise StorageError("STORAGE_CORRUPT", "database integrity check failed") from None
        if check is None or str(check[0]).lower() != "ok":
            raise StorageError("STORAGE_CORRUPT", "database integrity check failed")
        try:
            version = int(conn.execute("PRAGMA user_version").fetchone()[0])
        except sqlite3.Error:
            raise StorageError("STORAGE_CORRUPT", "cannot read schema version") from None
        if readonly:
            if version == 0:
                raise StorageError("STORAGE_NOT_INITIALIZED", "database schema is not initialized")
            if version != SCHEMA_VERSION:
                raise StorageError("STORAGE_SCHEMA_UNSUPPORTED", "unsupported database schema version")
        else:
            if version == 0:
                tables = conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
                ).fetchall()
                if tables:
                    raise StorageError("STORAGE_SCHEMA_UNSUPPORTED", "database has tables but no schema version")
                try:
                    conn.executescript(
                        "BEGIN IMMEDIATE;\n" + SCHEMA_FULL_SQL +
                        "\nINSERT INTO meta(key, value) VALUES ('schema_version', '" + str(SCHEMA_VERSION) + "');\n"
                        "PRAGMA user_version = " + str(SCHEMA_VERSION) + ";\nCOMMIT;"
                    )
                except sqlite3.Error:
                    try:
                        conn.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
                    raise StorageError("STORAGE_ERROR", "cannot initialize database schema") from None
            elif version in (1, 2):
                # Transactional migration to current schema; preserves accumulated history.
                try:
                    conn.execute("BEGIN IMMEDIATE")
                    if version == 1:
                        _execute_statements(conn, V2_TABLES_SQL)
                    _execute_statements(conn, V3_TABLES_SQL)
                    _ensure_candidates_endpoint(conn)
                    conn.execute(
                        "INSERT INTO meta(key, value) VALUES ('schema_version', ?) "
                        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                        (str(SCHEMA_VERSION),),
                    )
                    conn.execute("PRAGMA user_version = %d" % SCHEMA_VERSION)
                    conn.execute("COMMIT")
                except sqlite3.Error:
                    try:
                        conn.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
                    raise StorageError("STORAGE_MIGRATION_FAILED", "database migration failed") from None
            elif version != SCHEMA_VERSION:
                raise StorageError("STORAGE_SCHEMA_UNSUPPORTED", "unsupported database schema version")
        _secure_db_files(db_path)
        return conn
    except Exception:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
        raise
    finally:
        os.umask(old_umask)


def close_db(conn):
    if conn is not None:
        try:
            conn.close()
        except sqlite3.Error:
            pass


@contextmanager
def write_transaction(conn):
    try:
        conn.execute("BEGIN IMMEDIATE")
    except sqlite3.Error:
        raise StorageError("STORAGE_LOCKED", "database is locked or unavailable") from None
    try:
        yield conn
    except StorageError:
        try:
            conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        raise
    except sqlite3.Error:
        try:
            conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        raise StorageError("STORAGE_ERROR", "storage transaction failed") from None
    except Exception:
        try:
            conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        raise
    else:
        try:
            conn.execute("COMMIT")
        except sqlite3.Error:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise StorageError("STORAGE_ERROR", "storage commit failed") from None


def acquire_lock(lock_path):
    if not lock_path:
        raise StorageError("STORAGE_ERROR", "lock path is empty")
    if _is_symlink(lock_path):
        raise StorageError("STORAGE_SYMLINK", "lock path must not be a symlink")
    import fcntl
    flags = os.O_CREAT | os.O_RDWR
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    old_umask = os.umask(0o077)
    try:
        try:
            fd = os.open(lock_path, flags, 0o600)
        except OSError as exc:
            if getattr(exc, "errno", None) == getattr(os, "ELOOP", 40):
                raise StorageError("STORAGE_SYMLINK", "lock path must not be a symlink") from None
            raise StorageError("STORAGE_ERROR", "cannot open lock file") from None
        try:
            os.chmod(lock_path, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(fd)
            return None
        except OSError:
            os.close(fd)
            raise StorageError("STORAGE_ERROR", "cannot acquire lock") from None
        return fd
    finally:
        os.umask(old_umask)


def release_lock(fd):
    if fd is None:
        return
    try:
        import fcntl
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(fd)
    except OSError:
        pass


def insert_monitor_run(conn, started_at_ns, finished_at_ns, outcome, api_status, mihomo_version,
                       error_code, error_detail_redacted, observations_seen, observations_new, config_fingerprint):
    cur = conn.execute(
        "INSERT INTO monitor_runs (started_at_ns, finished_at_ns, outcome, api_status, mihomo_version, "
        "error_code, error_detail_redacted, observations_seen, observations_new, config_fingerprint) "
        "VALUES (?,?,?,?,?,?,?,?,?,?)",
        (started_at_ns, finished_at_ns, outcome, api_status, mihomo_version, error_code,
         error_detail_redacted, observations_seen, observations_new, config_fingerprint),
    )
    return cur.lastrowid


def update_monitor_run_outcome(conn, run_id, outcome, api_status, finished_at_ns, observations_seen, observations_new):
    conn.execute(
        "UPDATE monitor_runs SET outcome=?, api_status=?, finished_at_ns=?, observations_seen=?, observations_new=? "
        "WHERE run_id=?",
        (outcome, api_status, finished_at_ns, observations_seen, observations_new, run_id),
    )


def insert_api_failure(conn, run_id, at_ns, endpoint, http_status, error_code, detail_redacted):
    conn.execute(
        "INSERT INTO api_failures (run_id, at_ns, endpoint, http_status, error_code, detail_redacted) VALUES (?,?,?,?,?,?)",
        (run_id, at_ns, endpoint, http_status, error_code, detail_redacted),
    )


def fetch_existing_delay(conn, obs_key):
    row = conn.execute("SELECT delay_ms FROM observations WHERE obs_key = ?", (obs_key,)).fetchone()
    return None if row is None else row[0]


def insert_observation(conn, obs_key, run_id, generation_uid, instance_id, proxy_name,
                       observed_at_ns, delay_ms, success, series, test_url_digest):
    conn.execute(
        "INSERT INTO observations (obs_key, run_id, generation_uid, instance_id, proxy_name, source, "
        "observed_at_ns, delay_ms, success, series, test_url_digest) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (obs_key, run_id, generation_uid, instance_id, proxy_name, "mihomo_history",
         observed_at_ns, delay_ms, success, series, test_url_digest),
    )


def insert_conflict(conn, obs_key, run_id, existing_delay_ms, incoming_delay_ms, detected_at_ns):
    conn.execute(
        "INSERT INTO observation_conflicts (obs_key, run_id, existing_delay_ms, incoming_delay_ms, detected_at_ns) "
        "VALUES (?,?,?,?,?)",
        (obs_key, run_id, existing_delay_ms, incoming_delay_ms, detected_at_ns),
    )


def insert_gap_if_new(conn, instance_id, proxy_name, generation_uid, run_id, gap_start_ns, gap_end_ns,
                      detected_at_ns, reason):
    row = conn.execute(
        "SELECT 1 FROM observation_gaps WHERE instance_id=? AND proxy_name=? AND generation_uid IS ? "
        "AND gap_start_ns=? AND gap_end_ns=? AND reason=? LIMIT 1",
        (instance_id, proxy_name, generation_uid, gap_start_ns, gap_end_ns, reason),
    ).fetchone()
    if row is not None:
        return False
    conn.execute(
        "INSERT INTO observation_gaps (instance_id, proxy_name, generation_uid, run_id, gap_start_ns, "
        "gap_end_ns, detected_at_ns, reason) VALUES (?,?,?,?,?,?,?,?)",
        (instance_id, proxy_name, generation_uid, run_id, gap_start_ns, gap_end_ns, detected_at_ns, reason),
    )
    return True


def insert_selected_exit_change(conn, run_id, group_name, previous_selected, new_selected, changed_at_ns):
    conn.execute(
        "INSERT INTO selected_exit_changes (run_id, group_name, previous_selected, new_selected, changed_at_ns) "
        "VALUES (?,?,?,?,?)",
        (run_id, group_name, previous_selected, new_selected, changed_at_ns),
    )


def fetch_previous_selected(conn, group_name):
    row = conn.execute(
        "SELECT selected FROM run_group_state WHERE group_name=? ORDER BY run_id DESC LIMIT 1",
        (group_name,),
    ).fetchone()
    return None if row is None else row[0]


def upsert_group_state(conn, run_id, group_name, selected, fixed, test_url_digest, reserve_state,
                       members_total, members_available, observed_at_ns):
    conn.execute(
        "INSERT OR REPLACE INTO run_group_state (run_id, group_name, selected, fixed, test_url_digest, "
        "reserve_state, members_total, members_available, observed_at_ns) VALUES (?,?,?,?,?,?,?,?,?)",
        (run_id, group_name, selected, fixed, test_url_digest, reserve_state,
         members_total, members_available, observed_at_ns),
    )


def fetch_observations(conn, instance_id, proxy_name=None, since_ns=None, until_ns=None):
    clauses = ["instance_id = ?"]
    params = [instance_id]
    if proxy_name is not None:
        clauses.append("proxy_name = ?")
        params.append(proxy_name)
    if since_ns is not None:
        clauses.append("observed_at_ns >= ?")
        params.append(since_ns)
    if until_ns is not None:
        clauses.append("observed_at_ns <= ?")
        params.append(until_ns)
    sql = ("SELECT obs_uid, obs_key, run_id, generation_uid, instance_id, proxy_name, source, "
           "observed_at_ns, delay_ms, success, series, test_url_digest FROM observations WHERE " +
           " AND ".join(clauses) + " ORDER BY observed_at_ns ASC, delay_ms ASC, obs_uid ASC")
    return [dict(row) for row in conn.execute(sql, tuple(params)).fetchall()]


def fetch_generations(conn, instance_id, proxy_name=None, active_only=True):
    clauses = ["instance_id = ?"]
    params = [instance_id]
    if proxy_name is not None:
        clauses.append("proxy_name = ?")
        params.append(proxy_name)
    if active_only:
        clauses.append("active = 1")
    sql = "SELECT * FROM proxy_generations WHERE " + " AND ".join(clauses) + " ORDER BY generation_uid ASC"
    return [dict(row) for row in conn.execute(sql, tuple(params)).fetchall()]


def fetch_latest_run(conn):
    row = conn.execute("SELECT * FROM monitor_runs ORDER BY run_id DESC LIMIT 1").fetchone()
    return None if row is None else dict(row)


def fetch_latest_group_state(conn, group_name=None):
    if group_name is None:
        row = conn.execute("SELECT * FROM run_group_state ORDER BY run_id DESC LIMIT 1").fetchone()
    else:
        row = conn.execute("SELECT * FROM run_group_state WHERE group_name=? ORDER BY run_id DESC LIMIT 1",
                           (group_name,)).fetchone()
    return None if row is None else dict(row)


def count_table(conn, table):
    return int(conn.execute("SELECT COUNT(*) FROM " + table).fetchone()[0])


def insert_maintenance_run(conn, started_ns, finished_ns, outcome, mode, config_fp, summary_redacted):
    cur = conn.execute(
        "INSERT INTO maintenance_runs (started_at_ns, finished_at_ns, outcome, mode, config_fingerprint, summary_redacted) "
        "VALUES (?,?,?,?,?,?)", (started_ns, finished_ns, outcome, mode, config_fp, summary_redacted))
    return cur.lastrowid


def fetch_maintenance_state(conn, instance_id, proxy_name):
    row = conn.execute("SELECT * FROM maintenance_state WHERE instance_id=? AND proxy_name=?",
                       (instance_id, proxy_name)).fetchone()
    return None if row is None else dict(row)


def upsert_maintenance_state(conn, instance_id, proxy_name, state, state_since_ns, failure_start_ns,
                             failure_windows, recovery_start_ns, recovery_successes, cooldown_until_ns,
                             last_eval_ns, reasons_json):
    conn.execute(
        "INSERT INTO maintenance_state (instance_id, proxy_name, state, state_since_ns, failure_start_ns, "
        "failure_windows, recovery_start_ns, recovery_successes, cooldown_until_ns, last_eval_ns, reasons_json) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(instance_id, proxy_name) DO UPDATE SET "
        "state=excluded.state, state_since_ns=excluded.state_since_ns, failure_start_ns=excluded.failure_start_ns, "
        "failure_windows=excluded.failure_windows, recovery_start_ns=excluded.recovery_start_ns, "
        "recovery_successes=excluded.recovery_successes, cooldown_until_ns=excluded.cooldown_until_ns, "
        "last_eval_ns=excluded.last_eval_ns, reasons_json=excluded.reasons_json",
        (instance_id, proxy_name, state, state_since_ns, failure_start_ns, failure_windows,
         recovery_start_ns, recovery_successes, cooldown_until_ns, last_eval_ns, reasons_json))


def insert_active_verification(conn, run_id, instance_id, proxy_name, candidate_id, generation_uid,
                               observed_at_ns, source, check_kind, profile, attempts_total,
                               attempts_success, success, reason_code, detail_redacted):
    cur = conn.execute(
        "INSERT INTO active_verifications (run_id, instance_id, proxy_name, candidate_id, generation_uid, "
        "observed_at_ns, source, check_kind, profile, attempts_total, attempts_success, success, reason_code, detail_redacted) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (run_id, instance_id, proxy_name, candidate_id, generation_uid, observed_at_ns, source,
         check_kind, profile, attempts_total, attempts_success, success, reason_code, detail_redacted))
    return cur.lastrowid


def upsert_candidate(conn, c):
    conn.execute(
        "INSERT INTO candidates (candidate_id, instance_id, profile, transport, path_kind, proto, source, "
        "first_seen_ns, last_seen_ns, fresh_until_ns, last_verified_ns, verification_attempts, "
        "verification_successes, verification_failures, qualification, suitability, reasons_json, "
        "generation_ref, updated_at_ns, endpoint) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
        "ON CONFLICT(candidate_id) DO UPDATE SET last_seen_ns=excluded.last_seen_ns, fresh_until_ns=excluded.fresh_until_ns, "
        "last_verified_ns=excluded.last_verified_ns, verification_attempts=excluded.verification_attempts, "
        "verification_successes=excluded.verification_successes, verification_failures=excluded.verification_failures, "
        "qualification=excluded.qualification, suitability=excluded.suitability, reasons_json=excluded.reasons_json, "
        "generation_ref=excluded.generation_ref, updated_at_ns=excluded.updated_at_ns, "
        "endpoint=COALESCE(excluded.endpoint, candidates.endpoint)",
        (c["candidate_id"], c["instance_id"], c["profile"], c["transport"], c["path_kind"], c["proto"],
         c["source"], c["first_seen_ns"], c["last_seen_ns"], c["fresh_until_ns"], c.get("last_verified_ns"),
         c.get("verification_attempts", 0), c.get("verification_successes", 0),
         c.get("verification_failures", 0), c["qualification"], c["suitability"], c.get("reasons_json", "[]"),
         c.get("generation_ref"), c["updated_at_ns"], c.get("endpoint")))


def fetch_candidates(conn, instance_id, profile):
    rows = conn.execute(
        "SELECT * FROM candidates WHERE instance_id=? AND profile=? ORDER BY candidate_id ASC",
        (instance_id, profile)).fetchall()
    return [dict(r) for r in rows]


def create_transaction(conn, instance_id, proxy_name, profile, config_path, original_sha256,
                       candidate_sha256, old_server, old_port, new_server, new_port, stage, outcome,
                       reason_code, now_ns):
    cur = conn.execute(
        "INSERT INTO maintenance_transactions (instance_id, proxy_name, profile, config_path, "
        "original_sha256, candidate_sha256, old_server, old_port, new_server, new_port, stage, outcome, "
        "reason_code, started_ns, updated_ns) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (instance_id, proxy_name, profile, config_path, original_sha256, candidate_sha256,
         old_server, old_port, new_server, new_port, stage, outcome, reason_code, now_ns, now_ns))
    return cur.lastrowid


def update_transaction(conn, transaction_id, now_ns, stage=None, outcome=None, reason_code=None,
                       backup_path=None, backup_sha256=None, rollback_result=None, finished=False):
    sets = ["updated_ns=?"]
    params = [now_ns]
    if stage is not None:
        sets.append("stage=?")
        params.append(stage)
    if outcome is not None:
        sets.append("outcome=?")
        params.append(outcome)
    if reason_code is not None:
        sets.append("reason_code=?")
        params.append(reason_code)
    if backup_path is not None:
        sets.append("backup_path=?")
        params.append(backup_path)
    if backup_sha256 is not None:
        sets.append("backup_sha256=?")
        params.append(backup_sha256)
    if rollback_result is not None:
        sets.append("rollback_result=?")
        params.append(rollback_result)
    if finished:
        sets.append("finished_ns=?")
        params.append(now_ns)
    params.append(transaction_id)
    conn.execute("UPDATE maintenance_transactions SET " + ", ".join(sets) + " WHERE transaction_id=?", tuple(params))


def fetch_transaction(conn, transaction_id):
    row = conn.execute("SELECT * FROM maintenance_transactions WHERE transaction_id=?",
                       (transaction_id,)).fetchone()
    return None if row is None else dict(row)


def fetch_interrupted_transactions(conn, instance_id):
    rows = conn.execute(
        "SELECT * FROM maintenance_transactions WHERE instance_id=? AND stage IN "
        "('PREPARED','APPLYING','APPLIED','VERIFYING','ROLLING_BACK') ORDER BY transaction_id ASC",
        (instance_id,)).fetchall()
    return [dict(r) for r in rows]


def fetch_recent_transactions(conn, instance_id, limit=50):
    rows = conn.execute(
        "SELECT * FROM maintenance_transactions WHERE instance_id=? ORDER BY transaction_id DESC LIMIT ?",
        (instance_id, limit)).fetchall()
    return [dict(r) for r in rows]


def count_recent_auto_attempts(conn, instance_id, since_ns):
    row = conn.execute(
        "SELECT COUNT(*) FROM maintenance_transactions WHERE instance_id=? AND started_ns >= ? AND stage IN "
        "('PREPARED','APPLYING','APPLIED','VERIFYING','ROLLING_BACK','COMMITTED','ROLLED_BACK',"
        "'ROLLBACK_FAILED','BLOCKED_MANUAL_RECOVERY') AND outcome IS NOT 'DRY_RUN'",
        (instance_id, since_ns)).fetchone()
    return int(row[0])


def insert_journal_event(conn, transaction_id, instance_id, at_ns, stage, detail_redacted):
    cur = conn.execute(
        "INSERT INTO transaction_journal_events (transaction_id, instance_id, at_ns, stage, detail_redacted) "
        "VALUES (?,?,?,?,?)",
        (transaction_id, instance_id, at_ns, stage, detail_redacted))
    return cur.lastrowid


def fetch_journal_events(conn, transaction_id):
    rows = conn.execute(
        "SELECT event_id, transaction_id, instance_id, at_ns, stage, detail_redacted "
        "FROM transaction_journal_events WHERE transaction_id=? ORDER BY event_id ASC",
        (transaction_id,)).fetchall()
    return [dict(r) for r in rows]


def upsert_automation_block(conn, instance_id, proxy_name, block_code, reason_redacted, now_ns):
    conn.execute(
        "INSERT INTO automation_blocks (instance_id, proxy_name, block_code, reason_redacted, since_ns, active, cleared_at_ns) "
        "VALUES (?,?,?,?,?,1,NULL) ON CONFLICT(instance_id, proxy_name, block_code) DO UPDATE SET "
        "reason_redacted=excluded.reason_redacted, since_ns=excluded.since_ns, active=1, cleared_at_ns=NULL",
        (instance_id, proxy_name, block_code, reason_redacted, now_ns))


def fetch_active_blocks(conn, instance_id, proxy_name=None):
    clauses = ["instance_id=?", "active=1"]
    params = [instance_id]
    if proxy_name is not None:
        clauses.append("proxy_name IN ('', ?)")
        params.append(proxy_name)
    rows = conn.execute(
        "SELECT * FROM automation_blocks WHERE " + " AND ".join(clauses) + " ORDER BY since_ns ASC",
        tuple(params)).fetchall()
    return [dict(r) for r in rows]


def has_active_block(conn, instance_id, proxy_name=None):
    return bool(fetch_active_blocks(conn, instance_id, proxy_name))


def prune_retention(conn, now_ns, retention_days, generation_history_retention_days=None,
                    active_retention_days=None, candidate_retention_days=None):

    row = conn.execute("SELECT value FROM meta WHERE key='last_retention_ns'").fetchone()
    last = None
    if row is not None:
        try:
            last = int(row[0])
        except (TypeError, ValueError):
            last = None
    if last is not None and now_ns - last < RETENTION_CLEANUP_INTERVAL_NS:
        return {"pruned": False, "deleted": {}}
    cutoff = now_ns - retention_days * 86400 * 1000000000
    deleted = {}
    targets = [
        ("observations", "observed_at_ns"),
        ("api_failures", "at_ns"),
        ("observation_gaps", "gap_end_ns"),
        ("selected_exit_changes", "changed_at_ns"),
        ("observation_conflicts", "detected_at_ns"),
        ("run_group_state", "observed_at_ns"),
    ]
    for table, column in targets:
        cur = conn.execute("DELETE FROM %s WHERE %s < ?" % (table, column), (cutoff,))
        deleted[table] = cur.rowcount
    cur = conn.execute(
        "DELETE FROM monitor_runs WHERE started_at_ns < ? "
        "AND NOT EXISTS (SELECT 1 FROM observations WHERE observations.run_id = monitor_runs.run_id) "
        "AND NOT EXISTS (SELECT 1 FROM api_failures WHERE api_failures.run_id = monitor_runs.run_id) "
        "AND NOT EXISTS (SELECT 1 FROM observation_gaps WHERE observation_gaps.run_id = monitor_runs.run_id) "
        "AND NOT EXISTS (SELECT 1 FROM selected_exit_changes WHERE selected_exit_changes.run_id = monitor_runs.run_id) "
        "AND NOT EXISTS (SELECT 1 FROM observation_conflicts WHERE observation_conflicts.run_id = monitor_runs.run_id) "
        "AND NOT EXISTS (SELECT 1 FROM run_group_state WHERE run_group_state.run_id = monitor_runs.run_id)",
        (cutoff,),
    )
    deleted["monitor_runs"] = cur.rowcount
    gen_days = retention_days if generation_history_retention_days is None else generation_history_retention_days
    gen_cutoff = now_ns - gen_days * 86400 * 1000000000
    cur = conn.execute(
        "DELETE FROM proxy_generations WHERE active=0 AND ended_at_ns IS NOT NULL AND ended_at_ns < ? "
        "AND NOT EXISTS (SELECT 1 FROM observations WHERE observations.generation_uid = proxy_generations.generation_uid) "
        "AND NOT EXISTS (SELECT 1 FROM active_verifications WHERE active_verifications.generation_uid = proxy_generations.generation_uid)",
        (gen_cutoff,),
    )
    deleted["proxy_generations"] = cur.rowcount
    active_cut = now_ns - (retention_days if active_retention_days is None else active_retention_days) * 86400 * 1000000000
    cand_cut = now_ns - (retention_days if candidate_retention_days is None else candidate_retention_days) * 86400 * 1000000000
    cur = conn.execute("DELETE FROM active_verifications WHERE observed_at_ns < ?", (active_cut,))
    deleted["active_verifications"] = cur.rowcount
    cur = conn.execute("DELETE FROM candidates WHERE updated_at_ns < ?", (cand_cut,))
    deleted["candidates"] = cur.rowcount
    cur = conn.execute(
        "DELETE FROM maintenance_runs WHERE started_at_ns < ? AND NOT EXISTS "
        "(SELECT 1 FROM active_verifications WHERE active_verifications.run_id = maintenance_runs.run_id)",
        (active_cut,),
    )
    deleted["maintenance_runs"] = cur.rowcount
    tx_cut = now_ns - max(gen_days, 30) * 86400 * 1000000000
    cur = conn.execute(
        "DELETE FROM transaction_journal_events WHERE transaction_id IN "
        "(SELECT transaction_id FROM maintenance_transactions WHERE finished_ns IS NOT NULL AND "
        "finished_ns < ? AND stage NOT IN ('PREPARED','APPLYING','APPLIED','VERIFYING','ROLLING_BACK'))",
        (tx_cut,),
    )
    deleted["transaction_journal_events"] = cur.rowcount
    cur = conn.execute(
        "DELETE FROM maintenance_transactions WHERE finished_ns IS NOT NULL AND finished_ns < ? "
        "AND stage NOT IN ('PREPARED','APPLYING','APPLIED','VERIFYING','ROLLING_BACK')",
        (tx_cut,),
    )
    deleted["maintenance_transactions"] = cur.rowcount
    conn.execute(
        "INSERT INTO meta(key, value) VALUES ('last_retention_ns', ?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (str(now_ns),),
    )
    return {"pruned": True, "deleted": deleted}
