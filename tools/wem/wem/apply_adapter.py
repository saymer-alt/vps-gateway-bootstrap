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


def _fsync_dir(path):
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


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

    def create_backup(self, original_bytes, tx_key):
        if not isinstance(tx_key, str) or not tx_key.isalnum():
            raise TransactionError("BACKUP_KEY_INVALID", "backup key is invalid")
        self._ensure_backup_dir()
        name = "tx-%s.yaml.bak" % tx_key
        path = os.path.join(self.backup_dir, name)
        if os.path.islink(path):
            raise TransactionError("BACKUP_PATH_SYMLINK", "backup path must not be a symlink")
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        old_umask = os.umask(0o077)
        try:
            try:
                fd = os.open(path, flags, 0o600)
            except OSError:
                raise TransactionError("BACKUP_CREATE_FAILED", "cannot create backup file") from None
            try:
                os.write(fd, original_bytes)
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            os.umask(old_umask)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        _fsync_dir(self.backup_dir)
        with open(path, "rb") as fh:
            readback = fh.read()
        digest = _sha256(readback)
        if digest != _sha256(original_bytes):
            raise TransactionError("BACKUP_VERIFY_FAILED", "backup verification failed")
        return path, digest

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

    def _atomic_write(self, data, mode, uid, gid):
        if not isinstance(data, bytes):
            raise TransactionError("CONFIG_WRITE_FAILED", "write payload is not bytes")
        parent = os.path.dirname(self.config_path) or "."
        tmp = os.path.join(parent, ".wem-tx-%s.tmp" % os.urandom(8).hex())
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        old_umask = os.umask(0o077)
        try:
            try:
                fd = os.open(tmp, flags, 0o600)
            except OSError:
                raise TransactionError("CONFIG_WRITE_FAILED", "cannot create temporary config") from None
            try:
                os.write(fd, data)
                os.fsync(fd)
                try:
                    os.fchmod(fd, mode & 0o777)
                except OSError:
                    pass
                if hasattr(os, "fchown"):
                    try:
                        os.fchown(fd, uid, gid)
                    except OSError:
                        pass
            finally:
                os.close(fd)
            try:
                os.replace(tmp, self.config_path)
            except OSError:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
                raise TransactionError("CONFIG_WRITE_FAILED", "cannot replace managed configuration") from None
            _fsync_dir(parent)
        finally:
            os.umask(old_umask)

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
        self._atomic_write(candidate_bytes, original_mode, original_uid, original_gid)
        readback = self.read_sha256()
        if readback != _sha256(candidate_bytes):
            raise TransactionError("CONFIG_READBACK_MISMATCH", "candidate readback mismatch after apply")

    def restore_backup(self, backup_bytes, expected_original_sha256, mode=None):
        if _sha256(backup_bytes) != expected_original_sha256:
            raise TransactionError("ROLLBACK_BACKUP_CORRUPT", "backup checksum does not match")
        try:
            st = self._check_stat(self.config_path)
        except TransactionError:
            # If the managed path itself was replaced by a symlink/foreign file, do not
            # blindly overwrite it during automatic rollback.
            raise
        restore_mode = st.st_mode & 0o777 if mode is None else mode
        self._atomic_write(backup_bytes, restore_mode, st.st_uid, st.st_gid)
        if self.read_sha256() != expected_original_sha256:
            raise TransactionError("ROLLBACK_RESTORE_FAILED", "rollback readback mismatch")


class ManagedConfigAdapter:
    """File adapter + active Mihomo reload/functional verification for AUTO mode."""

    def __init__(self, config, client=None, allow_network=True):
        tcfg = config.transaction
        if tcfg is None:
            raise ConfigError("CONFIG_TRANSACTION_REQUIRED", "transaction section is required")
        self.config = config
        self.tcfg = tcfg
        self.file_adapter = ConfigFileAdapter(
            tcfg.config_path, tcfg.backup_dir, tcfg.owner_uid, tcfg.owner_gid)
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
