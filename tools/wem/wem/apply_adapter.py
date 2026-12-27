"""Permitted configuration apply adapters for WEM MVP-4 transactions.

No network imports live here: the active Mihomo maintenance client is in
http_client.py (the single approved network module).  The file adapter performs
fail-closed ownership/symlink/YAML checks, atomic writes, fsynced backups with
0600 permissions and byte-exact restoration.
"""
import hashlib
import os
import stat

from .models import ApiError, ConfigError, TransactionError
from .redact import redact_text
from .secret import read_secret
from .yaml_config import inspect_yaml, patch_proxy_endpoint

MAX_CONFIG_BYTES = 4 * 1024 * 1024


def _sha256(data):
    return hashlib.sha256(data).hexdigest()


def _fsync_dir(path, code="CONFIG_DIR_FSYNC_FAILED", message="cannot fsync directory"):
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        raise TransactionError(code, message) from None
    try:
        try:
            os.fsync(fd)
        except OSError:
            raise TransactionError(code, message) from None
    finally:
        os.close(fd)


def _write_all(fd, data, code="CONFIG_WRITE_FAILED", message="cannot write temporary config"):
    """Write the full buffer, handling short writes and EINTR; fail closed otherwise."""
    if not isinstance(data, bytes):
        raise TransactionError(code, message)
    view = memoryview(data)
    total = 0
    size = len(view)
    while total < size:
        try:
            written = os.write(fd, view[total:])
        except InterruptedError:
            continue
        except OSError:
            raise TransactionError(code, message) from None
        if type(written) is not int or written <= 0 or written > size - total:
            raise TransactionError(code, message)
        total += written
    return total


class ConfigFileAdapter:
    """Strict local file adapter for one managed Mihomo YAML configuration."""

    def __init__(self, config_path, backup_dir, owner_uid=None, owner_gid=None,
                 max_bytes=MAX_CONFIG_BYTES):
        self.config_path = config_path
        self.backup_dir = backup_dir
        self.owner_uid = os.geteuid() if owner_uid is None else owner_uid
        self.owner_gid = os.getegid() if owner_gid is None else owner_gid
        self.max_bytes = max_bytes

    def _check_stat(self, path, expected_uid=None, expected_gid=None):
        try:
            st = os.lstat(path)
        except OSError:
            raise TransactionError("CONFIG_UNAVAILABLE", "managed configuration is unavailable") from None
        if stat.S_ISLNK(st.st_mode):
            raise TransactionError("CONFIG_SYMLINK", "managed configuration must not be a symlink")
        if not stat.S_ISREG(st.st_mode):
            raise TransactionError("CONFIG_NOT_REGULAR", "managed configuration must be a regular file")
        uid = self.owner_uid if expected_uid is None else expected_uid
        gid = self.owner_gid if expected_gid is None else expected_gid
        if st.st_uid != uid or st.st_gid != gid:
            raise TransactionError("CONFIG_EXTERNAL_OWNER", "managed configuration has an unexpected owner")
        if st.st_mode & 0o022:
            raise TransactionError("CONFIG_PERMISSIONS_UNSAFE", "managed configuration must not be group/other writable")
        if st.st_size > self.max_bytes:
            raise TransactionError("CONFIG_TOO_LARGE", "managed configuration exceeds the size limit")
        return st

    def _read_bytes_safe(self):
        self._check_stat(self.config_path)
        flags = os.O_RDONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            fd = os.open(self.config_path, flags)
        except OSError as exc:
            if getattr(exc, "errno", None) == getattr(os, "ELOOP", 40):
                raise TransactionError("CONFIG_SYMLINK", "managed configuration must not be a symlink") from None
            raise TransactionError("CONFIG_UNAVAILABLE", "managed configuration is unavailable") from None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise TransactionError("CONFIG_NOT_REGULAR", "managed configuration must be a regular file")
            if st.st_size > self.max_bytes:
                raise TransactionError("CONFIG_TOO_LARGE", "managed configuration exceeds the size limit")
            chunks = []
            total = 0
            while total <= self.max_bytes:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            if total > self.max_bytes:
                raise TransactionError("CONFIG_TOO_LARGE", "managed configuration exceeds the size limit")
            return b"".join(chunks), st
        finally:
            os.close(fd)

    def inspect_config(self):
        raw, st = self._read_bytes_safe()
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise TransactionError("CONFIG_ENCODING_ERROR", "managed configuration is not valid UTF-8") from None
        if text.startswith("\ufeff"):
            raise TransactionError("CONFIG_ENCODING_ERROR", "managed configuration must not contain a BOM")
        if text.encode("utf-8") != raw:
            raise TransactionError("CONFIG_ENCODING_ERROR", "managed configuration encoding is not canonical UTF-8")
        _root, data = inspect_yaml(text)
        return {
            "text": text,
            "bytes": raw,
            "sha256": _sha256(raw),
            "mode": stat.S_IMODE(st.st_mode),
            "uid": st.st_uid,
            "gid": st.st_gid,
            "data": data,
        }

    def read_sha256(self):
        raw, _st = self._read_bytes_safe()
        return _sha256(raw)

    def _ensure_backup_dir(self):
        if not os.path.isabs(self.backup_dir):
            raise TransactionError("BACKUP_DIR_INVALID", "backup directory must be absolute")
        if os.path.islink(self.backup_dir):
            raise TransactionError("BACKUP_DIR_SYMLINK", "backup directory must not be a symlink")
        if not os.path.isdir(self.backup_dir):
            try:
                os.makedirs(self.backup_dir, 0o700)
            except OSError:
                raise TransactionError("BACKUP_DIR_ERROR", "cannot create backup directory") from None
        try:
            os.chmod(self.backup_dir, 0o700)
        except OSError:
            raise TransactionError("BACKUP_DIR_ERROR", "cannot secure backup directory") from None
        try:
            st = os.lstat(self.backup_dir)
        except OSError:
            raise TransactionError("BACKUP_DIR_ERROR", "cannot inspect backup directory") from None
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise TransactionError("BACKUP_DIR_ERROR", "backup directory is invalid")
        if st.st_uid != self.owner_uid or st.st_gid != self.owner_gid:
            try:
                os.chown(self.backup_dir, self.owner_uid, self.owner_gid)
            except OSError:
                raise TransactionError("BACKUP_DIR_ERROR", "cannot set backup directory ownership") from None
            try:
                st = os.lstat(self.backup_dir)
            except OSError:
                raise TransactionError("BACKUP_DIR_ERROR", "cannot inspect backup directory") from None
            if st.st_uid != self.owner_uid or st.st_gid != self.owner_gid:
                raise TransactionError("BACKUP_DIR_ERROR", "backup directory ownership verification failed")
        if stat.S_IMODE(st.st_mode) != 0o700:
            raise TransactionError("BACKUP_DIR_ERROR", "backup directory mode verification failed")

    def create_backup(self, original_bytes, tx_key):
        if not isinstance(tx_key, str) or not tx_key.isalnum():
            raise TransactionError("BACKUP_KEY_INVALID", "backup key is invalid")
        if not isinstance(original_bytes, bytes):
            raise TransactionError("BACKUP_CREATE_FAILED", "backup payload is not bytes")
        self._ensure_backup_dir()
        name = "tx-%s.yaml.bak" % tx_key
        path = os.path.join(self.backup_dir, name)
        if os.path.islink(path):
            raise TransactionError("BACKUP_PATH_SYMLINK", "backup path must not be a symlink")
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        old_umask = os.umask(0o077)
        fd = None
        created = False
        try:
            try:
                fd = os.open(path, flags, 0o600)
                created = True
            except OSError:
                raise TransactionError("BACKUP_CREATE_FAILED", "cannot create backup file") from None
            try:
                _write_all(fd, original_bytes, "BACKUP_CREATE_FAILED", "cannot write backup file")
                try:
                    os.fchmod(fd, 0o600)
                except OSError:
                    raise TransactionError("BACKUP_METADATA_FAILED", "cannot set backup mode") from None
                try:
                    if hasattr(os, "fchown"):
                        os.fchown(fd, self.owner_uid, self.owner_gid)
                except OSError:
                    raise TransactionError("BACKUP_METADATA_FAILED", "cannot set backup ownership") from None
                try:
                    st = os.fstat(fd)
                except OSError:
                    raise TransactionError("BACKUP_METADATA_FAILED", "cannot verify backup metadata") from None
                if (not stat.S_ISREG(st.st_mode) or st.st_uid != self.owner_uid
                        or st.st_gid != self.owner_gid or stat.S_IMODE(st.st_mode) != 0o600):
                    raise TransactionError("BACKUP_METADATA_FAILED", "backup metadata verification failed")
                try:
                    os.fsync(fd)
                except OSError:
                    raise TransactionError("BACKUP_FSYNC_FAILED", "cannot fsync backup file") from None
            finally:
                if fd is not None:
                    os.close(fd)
                    fd = None
            with open(path, "rb") as fh:
                readback = fh.read(self.max_bytes + 1)
            if len(readback) > self.max_bytes or _sha256(readback) != _sha256(original_bytes):
                raise TransactionError("BACKUP_VERIFY_FAILED", "backup verification failed")
            _fsync_dir(self.backup_dir, "BACKUP_FSYNC_FAILED", "cannot fsync backup directory")
        except Exception:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
            if created:
                try:
                    os.unlink(path)
                except OSError:
                    pass
            raise
        finally:
            os.umask(old_umask)
        return path, _sha256(original_bytes)

    def load_backup(self, backup_path, expected_sha256):
        if not backup_path or not os.path.isabs(backup_path):
            raise TransactionError("ROLLBACK_BACKUP_MISSING", "backup path is invalid")
        try:
            st = os.lstat(backup_path)
        except OSError:
            raise TransactionError("ROLLBACK_BACKUP_MISSING", "backup file is missing") from None
        if stat.S_ISLNK(st.st_mode):
            raise TransactionError("ROLLBACK_BACKUP_SYMLINK", "backup file must not be a symlink")
        if not stat.S_ISREG(st.st_mode):
            raise TransactionError("ROLLBACK_BACKUP_MISSING", "backup file is not regular")
        if (st.st_uid != self.owner_uid or st.st_gid != self.owner_gid
                or stat.S_IMODE(st.st_mode) != 0o600):
            raise TransactionError("ROLLBACK_BACKUP_METADATA",
                                   "backup file ownership or mode is invalid")
        if st.st_size > self.max_bytes:
            raise TransactionError("ROLLBACK_BACKUP_CORRUPT", "backup file exceeds the size limit")
        flags = os.O_RDONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            fd = os.open(backup_path, flags)
        except OSError:
            raise TransactionError("ROLLBACK_BACKUP_MISSING", "backup file is unavailable") from None
        try:
            chunks = []
            total = 0
            while total <= self.max_bytes:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            data = b"".join(chunks)
        finally:
            os.close(fd)
        if _sha256(data) != expected_sha256:
            raise TransactionError("ROLLBACK_BACKUP_CORRUPT", "backup checksum does not match")
        return data

    def _atomic_write(self, data, mode, uid, gid, final_cas_expected_sha256=None):
        if (not isinstance(data, bytes) or type(mode) is not int or type(uid) is not int
                or type(gid) is not int):
            raise TransactionError("CONFIG_WRITE_FAILED", "write parameters are invalid")
        parent = os.path.dirname(self.config_path) or "."
        tmp = os.path.join(parent, ".wem-tx-%s.tmp" % os.urandom(8).hex())
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        old_umask = os.umask(0o077)
        fd = None
        tmp_exists = False
        replaced = False
        try:
            try:
                fd = os.open(tmp, flags, 0o600)
                tmp_exists = True
            except OSError:
                raise TransactionError("CONFIG_WRITE_FAILED", "cannot create temporary config") from None
            try:
                _write_all(fd, data, "CONFIG_WRITE_FAILED", "cannot write temporary config")
                try:
                    os.fchmod(fd, mode & 0o7777)
                except OSError:
                    raise TransactionError("CONFIG_METADATA_FAILED", "cannot apply temporary config mode") from None
                try:
                    if hasattr(os, "fchown"):
                        os.fchown(fd, uid, gid)
                except OSError:
                    raise TransactionError("CONFIG_METADATA_FAILED", "cannot apply temporary config ownership") from None
                try:
                    st = os.fstat(fd)
                except OSError:
                    raise TransactionError("CONFIG_METADATA_MISMATCH", "cannot verify temporary config metadata") from None
                if (not stat.S_ISREG(st.st_mode) or st.st_uid != uid or st.st_gid != gid
                        or stat.S_IMODE(st.st_mode) != (mode & 0o7777)):
                    raise TransactionError("CONFIG_METADATA_MISMATCH", "temporary config metadata mismatch")
                try:
                    os.fsync(fd)
                except OSError:
                    raise TransactionError("CONFIG_FSYNC_FAILED", "cannot fsync temporary config") from None
            finally:
                if fd is not None:
                    os.close(fd)
                    fd = None
            # Verify temporary file size and SHA-256 before replace.
            try:
                tst = os.lstat(tmp)
            except OSError:
                raise TransactionError("CONFIG_TEMP_VERIFY_FAILED", "temporary config is unavailable") from None
            if stat.S_ISLNK(tst.st_mode) or not stat.S_ISREG(tst.st_mode) or tst.st_size != len(data):
                raise TransactionError("CONFIG_TEMP_VERIFY_FAILED", "temporary config size verification failed")
            read_flags = os.O_RDONLY
            if hasattr(os, "O_NOFOLLOW"):
                read_flags |= os.O_NOFOLLOW
            try:
                rfd = os.open(tmp, read_flags)
            except OSError:
                raise TransactionError("CONFIG_TEMP_VERIFY_FAILED", "temporary config is unavailable") from None
            try:
                chunks = []
                total = 0
                while total <= self.max_bytes:
                    chunk = os.read(rfd, 65536)
                    if not chunk:
                        break
                    chunks.append(chunk)
                    total += len(chunk)
                raw = b"".join(chunks)
            finally:
                os.close(rfd)
            if len(raw) != len(data) or _sha256(raw) != _sha256(data):
                raise TransactionError("CONFIG_TEMP_VERIFY_FAILED", "temporary config content verification failed")
            # Final CAS immediately before atomic replace; external edits win.
            if final_cas_expected_sha256 is not None:
                current_sha = self.read_sha256()
                if current_sha != final_cas_expected_sha256:
                    raise TransactionError("CONFIG_CHANGED_EXTERNALLY", "managed configuration changed externally")
            try:
                os.replace(tmp, self.config_path)
                replaced = True
                tmp_exists = False
            except OSError:
                raise TransactionError("CONFIG_WRITE_FAILED", "cannot replace managed configuration") from None
            _fsync_dir(parent, "CONFIG_DIR_FSYNC_FAILED", "cannot fsync configuration directory")
            try:
                pst = os.lstat(self.config_path)
            except OSError:
                raise TransactionError("CONFIG_READBACK_MISMATCH", "managed configuration is unavailable after replace") from None
            if (stat.S_ISLNK(pst.st_mode) or not stat.S_ISREG(pst.st_mode)
                    or pst.st_uid != uid or pst.st_gid != gid
                    or stat.S_IMODE(pst.st_mode) != (mode & 0o7777)):
                raise TransactionError("CONFIG_METADATA_MISMATCH", "managed configuration metadata mismatch after replace")
            if self.read_sha256() != _sha256(data):
                raise TransactionError("CONFIG_READBACK_MISMATCH", "managed configuration readback mismatch after replace")
        finally:
            os.umask(old_umask)
            if tmp_exists and not replaced:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass

    def write_candidate(self, candidate_text, expected_original_sha256, original_mode, original_uid, original_gid):
        if not isinstance(candidate_text, str):
            raise TransactionError("CANDIDATE_INVALID", "candidate configuration is not text")
        candidate_bytes = candidate_text.encode("utf-8")
        if len(candidate_bytes) > self.max_bytes:
            raise TransactionError("CANDIDATE_INVALID", "candidate configuration exceeds the size limit")
        # Re-check current on-disk state immediately before mutation (external edit gate).
        current = self.inspect_config()
        if current["sha256"] != expected_original_sha256:
            raise TransactionError("CONFIG_CHANGED_EXTERNALLY", "managed configuration changed externally")
        self._atomic_write(candidate_bytes, original_mode, original_uid, original_gid,
                           final_cas_expected_sha256=expected_original_sha256)
        readback = self.read_sha256()
        if readback != _sha256(candidate_bytes):
            raise TransactionError("CONFIG_READBACK_MISMATCH", "candidate readback mismatch after apply")

    def restore_backup(self, backup_bytes, expected_original_sha256, mode=None, allowed_current_sha256=None):
        if _sha256(backup_bytes) != expected_original_sha256:
            raise TransactionError("ROLLBACK_BACKUP_CORRUPT", "backup checksum does not match")
        current_sha = self.read_sha256()
        if allowed_current_sha256 is not None and current_sha not in allowed_current_sha256:
            raise TransactionError("CONFIG_CHANGED_EXTERNALLY", "managed configuration changed externally")
        st = self._check_stat(self.config_path)
        restore_mode = st.st_mode & 0o777 if mode is None else mode
        self._atomic_write(backup_bytes, restore_mode, st.st_uid, st.st_gid,
                           final_cas_expected_sha256=current_sha)
        if self.read_sha256() != expected_original_sha256:
            raise TransactionError("ROLLBACK_RESTORE_FAILED", "rollback readback mismatch")

    # ---- high-level transactional backend operations (M4-03) ----------------
    def preview_endpoint(self, proxy_name, new_server, new_port, expected_sha256=None):
        snap = self.inspect_config()
        if expected_sha256 is not None and snap["sha256"] != expected_sha256:
            raise TransactionError("CONFIG_CHANGED_EXTERNALLY", "managed configuration changed externally")
        patch = patch_proxy_endpoint(snap["text"], proxy_name, new_server, new_port)
        return {
            "original_sha256": snap["sha256"],
            "candidate_sha256": patch["candidate_sha256"],
            "diff_paths": patch["diff_paths"],
            "old_server": patch["old_server"],
            "old_port": patch["old_port"],
            "new_server": patch["new_server"],
            "new_port": patch["new_port"],
        }

    def backup_for_tx(self, tx_key, expected_sha256):
        snap = self.inspect_config()
        if snap["sha256"] != expected_sha256:
            raise TransactionError("CONFIG_CHANGED_EXTERNALLY", "managed configuration changed externally")
        backup_path, backup_sha = self.create_backup(snap["bytes"], tx_key)
        if backup_sha != expected_sha256:
            raise TransactionError("BACKUP_VERIFY_FAILED", "backup verification failed")
        return backup_path, backup_sha

    def apply_endpoint(self, tx_key, proxy_name, new_server, new_port, expected_sha256):
        backup_path = os.path.join(self.backup_dir, "tx-%s.yaml.bak" % tx_key)
        self.load_backup(backup_path, expected_sha256)
        snap = self.inspect_config()
        if snap["sha256"] != expected_sha256:
            raise TransactionError("CONFIG_CHANGED_EXTERNALLY", "managed configuration changed externally")
        patch = patch_proxy_endpoint(snap["text"], proxy_name, new_server, new_port)
        self.write_candidate(patch["candidate_text"], expected_sha256, snap["mode"], snap["uid"], snap["gid"])
        if self.read_sha256() != patch["candidate_sha256"]:
            raise TransactionError("CONFIG_READBACK_MISMATCH", "candidate readback mismatch after apply")
        return {
            "original_sha256": expected_sha256,
            "candidate_sha256": patch["candidate_sha256"],
            "diff_paths": patch["diff_paths"],
            "old_server": patch["old_server"],
            "old_port": patch["old_port"],
            "new_server": patch["new_server"],
            "new_port": patch["new_port"],
        }

    def restore_from_backup(self, backup_path, original_sha256, allowed_current_sha256, mode=None):
        backup_bytes = self.load_backup(backup_path, original_sha256)
        self.restore_backup(backup_bytes, original_sha256, mode=mode,
                            allowed_current_sha256=allowed_current_sha256)
        if self.read_sha256() != original_sha256:
            raise TransactionError("ROLLBACK_RESTORE_FAILED", "rollback readback mismatch")
        return original_sha256


class _ActiveReloadOps:
    """Shared active Mihomo reload/functional verification for adapters."""

    def _init_active_client(self, config, client, allow_network):
        self.config = config
        self.tcfg = config.transaction
        self._client = client
        self._allow_network = allow_network
        if self._client is None and allow_network:
            secret = read_secret(config.mihomo.secret_ref_type, config.mihomo.secret_ref_path)
            from .http_client import ActiveMaintenanceClient
            self._client = ActiveMaintenanceClient(
                config.mihomo.api_base, config.mihomo.api_timeout_ms,
                config.mihomo.max_response_bytes, secret)

    def _require_client(self):
        if self._client is None:
            raise TransactionError("ACTIVE_ADAPTER_NOT_CONFIGURED", "active maintenance adapter is not configured")
        return self._client

    def reload_config(self, config_path):
        client = self._require_client()
        from .monitor import normalize_version
        version = client.get_version()
        if normalize_version(version) != normalize_version(self.config.mihomo.expected_version):
            raise TransactionError("API_VERSION_INCOMPATIBLE", "Mihomo API version does not match expected version")
        return client.reload_config(config_path)

    def verify_functional(self, proxy_name):
        client = self._require_client()
        target_url = self.config.health_policy.targets[0].url
        timeout_ms = min(max(self.config.health_policy.request_timeout_ms, 100), 10000)
        last_delay = None
        for _ in range(self.tcfg.functional_repeats):
            last_delay = client.probe_proxy_delay(proxy_name, target_url, timeout_ms)
        return last_delay


class ManagedConfigAdapter(_ActiveReloadOps):
    """File adapter + active Mihomo reload/functional verification for AUTO mode."""

    def __init__(self, config, client=None, allow_network=True):
        tcfg = config.transaction
        if tcfg is None:
            raise ConfigError("CONFIG_TRANSACTION_REQUIRED", "transaction section is required")
        self.file_adapter = ConfigFileAdapter(
            tcfg.config_path, tcfg.backup_dir, tcfg.owner_uid, tcfg.owner_gid)
        self._init_active_client(config, client, allow_network)

    def inspect_config(self):
        return self.file_adapter.inspect_config()

    def read_sha256(self):
        return self.file_adapter.read_sha256()

    def create_backup(self, original_bytes, tx_key):
        return self.file_adapter.create_backup(original_bytes, tx_key)

    def load_backup(self, backup_path, expected_sha256):
        return self.file_adapter.load_backup(backup_path, expected_sha256)

    def write_candidate(self, candidate_text, expected_original_sha256, original_mode, original_uid, original_gid):
        return self.file_adapter.write_candidate(
            candidate_text, expected_original_sha256, original_mode, original_uid, original_gid)

    def restore_backup(self, backup_bytes, expected_original_sha256, mode=None):
        return self.file_adapter.restore_backup(backup_bytes, expected_original_sha256, mode)

    def preview_endpoint(self, proxy_name, new_server, new_port, expected_sha256=None):
        return self.file_adapter.preview_endpoint(proxy_name, new_server, new_port, expected_sha256)

    def backup_for_tx(self, tx_key, expected_sha256):
        return self.file_adapter.backup_for_tx(tx_key, expected_sha256)

    def apply_endpoint(self, tx_key, proxy_name, new_server, new_port, expected_sha256):
        return self.file_adapter.apply_endpoint(tx_key, proxy_name, new_server, new_port, expected_sha256)

    def restore_from_backup(self, backup_path, original_sha256, allowed_current_sha256, mode=None):
        return self.file_adapter.restore_from_backup(backup_path, original_sha256, allowed_current_sha256, mode)


class BrokerConfigAdapter(_ActiveReloadOps):
    """Privilege-separated adapter: root config broker does all file mutations.

    WEM never receives configuration text or secrets; the broker returns only
    hashes and diff metadata over a peer-verified Unix socket.
    """

    def __init__(self, config, client=None, allow_network=True, broker_client=None):
        tcfg = config.transaction
        if tcfg is None or not getattr(tcfg, "broker_socket", None):
            raise ConfigError("CONFIG_TRANSACTION_REQUIRED", "broker_socket is required for the broker adapter")
        from .config_broker import ConfigBrokerClient
        self.broker = broker_client or ConfigBrokerClient(tcfg.broker_socket)
        status = self.broker.request({"op": "status"})
        if status.get("config_path") != tcfg.config_path or status.get("proxy_name") != tcfg.proxy_name:
            raise TransactionError("BROKER_CONFIG_MISMATCH", "broker configuration does not match WEM transaction config")
        self._init_active_client(config, client, allow_network)

    def read_sha256(self):
        return self.broker.request({"op": "read_sha"})["sha256"]

    def preview_endpoint(self, proxy_name, new_server, new_port, expected_sha256=None):
        payload = {"op": "preview", "proxy_name": proxy_name, "server": new_server, "port": int(new_port)}
        if expected_sha256 is not None:
            payload["expected_sha256"] = expected_sha256
        res = self.broker.request(payload)
        return {
            "original_sha256": res["original_sha256"],
            "candidate_sha256": res["candidate_sha256"],
            "diff_paths": res["diff_paths"],
            "old_server": res["old_server"],
            "old_port": res["old_port"],
            "new_server": res["new_server"],
            "new_port": res["new_port"],
        }

    def backup_for_tx(self, tx_key, expected_sha256):
        res = self.broker.request({"op": "backup", "tx_key": tx_key, "expected_sha256": expected_sha256})
        return res["backup_path"], res["backup_sha256"]

    def apply_endpoint(self, tx_key, proxy_name, new_server, new_port, expected_sha256):
        res = self.broker.request({
            "op": "apply", "tx_key": tx_key, "proxy_name": proxy_name,
            "server": new_server, "port": int(new_port), "expected_sha256": expected_sha256,
        })
        return {
            "original_sha256": res["original_sha256"],
            "candidate_sha256": res["candidate_sha256"],
            "diff_paths": res["diff_paths"],
            "old_server": res["old_server"],
            "old_port": res["old_port"],
            "new_server": res["new_server"],
            "new_port": res["new_port"],
        }

    def restore_from_backup(self, backup_path, original_sha256, allowed_current_sha256, mode=None):
        res = self.broker.request({
            "op": "restore", "backup_path": backup_path, "original_sha256": original_sha256,
            "allowed_current_sha256": list(allowed_current_sha256),
        })
        return res["restored_sha256"]


def build_managed_adapter(config, client=None, allow_network=True, adapter=None):
    """Build the configured transaction adapter (file or privilege-separated broker)."""
    if adapter is not None:
        return adapter
    tcfg = config.transaction
    if tcfg is None:
        raise ConfigError("CONFIG_TRANSACTION_REQUIRED", "transaction section is required")
    if getattr(tcfg, "broker_socket", None):
        return BrokerConfigAdapter(config, client=client, allow_network=allow_network)
    return ManagedConfigAdapter(config, client=client, allow_network=allow_network)
