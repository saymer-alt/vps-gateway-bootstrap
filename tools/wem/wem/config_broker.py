"""WEM privileged configuration broker for one managed Mihomo YAML file (M4-03).

WEM runs unprivileged (`wem` user, ProtectSystem=strict, NoNewPrivileges=true)
while the production Mihomo configuration is root-owned 0600. A small root
service performs all reads/writes of that single managed file over a Unix
socket, verifies SO_PEERCRED, enforces CAS + strict YAML endpoint-only diff,
keeps root-only 0600 backups, performs atomic replace/restore and returns only
hashes and diff metadata (never configuration contents or secrets).

Protocol: one newline-terminated JSON object per connection.
"""
import argparse
import grp
import json
import os
import re
import signal
import socket
import stat
import struct
import sys

from .apply_adapter import ConfigFileAdapter
from .config import strict_json_loads
from .models import ConfigError, TransactionError
from .yaml_config import patch_proxy_endpoint

BROKER_VERSION = 1
MAX_REQUEST_BYTES = 65536
MAX_RESPONSE_BYTES = 65536
DEFAULT_TIMEOUT_S = 10.0
MAX_CONFIG_BYTES_DEFAULT = 4 * 1024 * 1024

_TX_KEY_RE = re.compile(r"^[A-Za-z0-9]{1,32}$")
_SHA_RE = re.compile(r"^[0-9a-f]{64}$")
_BACKUP_NAME_RE = re.compile(r"^tx-[A-Za-z0-9]{1,32}\.yaml\.bak$")
_ALLOWED_CONFIG_FIELDS = {
    "schema_version", "socket_path", "socket_mode", "socket_group",
    "allowed_uid", "config_path", "proxy_name", "backup_dir",
    "owner_uid", "owner_gid", "max_config_bytes",
}


def _is_int(value):
    return type(value) is int


def _has_control(value):
    return any(ord(ch) < 32 for ch in value)


def _require_abs_path(value, field):
    if not isinstance(value, str) or not value or not os.path.isabs(value) or _has_control(value):
        raise TransactionError("BROKER_CONFIG_INVALID", field + " must be an absolute path")
    return value


def load_broker_config(path, require_root_owner=False):
    """Load root-owned broker configuration strictly (no unknown fields)."""
    if not isinstance(path, str) or not os.path.isabs(path) or _has_control(path):
        raise TransactionError("BROKER_CONFIG_INVALID", "broker config path is invalid")
    try:
        st = os.lstat(path)
    except OSError:
        raise TransactionError("BROKER_CONFIG_UNAVAILABLE", "broker config is unavailable") from None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise TransactionError("BROKER_CONFIG_INVALID", "broker config must be a regular non-symlink file")
    if require_root_owner:
        if st.st_uid != 0 or (st.st_mode & 0o022):
            raise TransactionError("BROKER_CONFIG_INVALID", "broker config must be root-owned and not group/other writable")
    try:
        with open(path, "rb") as fh:
            raw = fh.read(MAX_REQUEST_BYTES + 1)
    except OSError:
        raise TransactionError("BROKER_CONFIG_UNAVAILABLE", "broker config is unavailable") from None
    if len(raw) > MAX_REQUEST_BYTES:
        raise TransactionError("BROKER_CONFIG_INVALID", "broker config is too large")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise TransactionError("BROKER_CONFIG_INVALID", "broker config is not valid UTF-8") from None
    try:
        data = strict_json_loads(text, "BROKER_CONFIG")
    except ConfigError as exc:
        raise TransactionError("BROKER_CONFIG_INVALID", exc.message) from None
    if type(data) is not dict:
        raise TransactionError("BROKER_CONFIG_INVALID", "broker config must be an object")
    unknown = sorted(set(data.keys()) - _ALLOWED_CONFIG_FIELDS)
    if unknown:
        raise TransactionError("BROKER_CONFIG_INVALID", "broker config has unknown field(s): " + ", ".join(unknown))
    if data.get("schema_version") != 1:
        raise TransactionError("BROKER_CONFIG_INVALID", "broker config schema_version must be 1")
    for field in ("socket_path", "config_path", "backup_dir"):
        if field not in data:
            raise TransactionError("BROKER_CONFIG_INVALID", "broker config missing " + field)
        _require_abs_path(data[field], field)
    proxy_name = data.get("proxy_name")
    if not isinstance(proxy_name, str) or not proxy_name.strip() or _has_control(proxy_name):
        raise TransactionError("BROKER_CONFIG_INVALID", "broker config proxy_name is invalid")
    allowed_uid = data.get("allowed_uid")
    if not _is_int(allowed_uid) or allowed_uid < 0 or allowed_uid > 4294967295:
        raise TransactionError("BROKER_CONFIG_INVALID", "broker config allowed_uid is invalid")
    for field in ("owner_uid", "owner_gid"):
        if field in data and data[field] is not None:
            if not _is_int(data[field]) or data[field] < 0 or data[field] > 4294967295:
                raise TransactionError("BROKER_CONFIG_INVALID", field + " is invalid")
    if "socket_mode" in data and data["socket_mode"] is not None:
        mode = data["socket_mode"]
        if not _is_int(mode) or mode < 0 or mode > 0o777:
            raise TransactionError("BROKER_CONFIG_INVALID", "socket_mode is invalid")
    if "socket_group" in data and data["socket_group"] is not None:
        if not isinstance(data["socket_group"], str) or not data["socket_group"].strip():
            raise TransactionError("BROKER_CONFIG_INVALID", "socket_group is invalid")
    if "max_config_bytes" in data and data["max_config_bytes"] is not None:
        mcb = data["max_config_bytes"]
        if not _is_int(mcb) or mcb < 65536 or mcb > 16 * 1024 * 1024:
            raise TransactionError("BROKER_CONFIG_INVALID", "max_config_bytes is invalid")
    return {
        "schema_version": 1,
        "socket_path": data["socket_path"],
        "socket_mode": data.get("socket_mode", 0o660),
        "socket_group": data.get("socket_group"),
        "allowed_uid": allowed_uid,
        "config_path": data["config_path"],
        "proxy_name": proxy_name,
        "backup_dir": data["backup_dir"],
        "owner_uid": data.get("owner_uid", 0),
        "owner_gid": data.get("owner_gid", 0),
        "max_config_bytes": data.get("max_config_bytes", MAX_CONFIG_BYTES_DEFAULT),
    }


def peer_credentials(sock):
    """Return (pid, uid, gid) for a connected AF_UNIX peer, fail closed if unsupported."""
    so_peercred = getattr(socket, "SO_PEERCRED", None)
    if so_peercred is None:
        raise TransactionError("BROKER_PEERCRED_UNAVAILABLE", "SO_PEERCRED is unavailable")
    try:
        raw = sock.getsockopt(socket.SOL_SOCKET, so_peercred, struct.calcsize("3i"))
        pid, uid, gid = struct.unpack("3i", raw)
    except (OSError, struct.error):
        raise TransactionError("BROKER_PEERCRED_UNAVAILABLE", "cannot read peer credentials") from None
    return int(pid), int(uid), int(gid)


def sd_notify(message):
    """Send a systemd readiness datagram when NOTIFY_SOCKET is set (AF_UNIX only)."""
    address = os.environ.get("NOTIFY_SOCKET")
    if not address:
        return False
    if address.startswith("@"):
        address = "\x00" + address[1:]
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        try:
            sock.connect(address)
            sock.sendall(message.encode("utf-8"))
        except OSError:
            raise TransactionError("BROKER_NOTIFY_FAILED", "cannot notify systemd readiness") from None
    finally:
        sock.close()
    return True


class ConfigBrokerServer:
    """Single-threaded root broker for one managed YAML configuration."""

    def __init__(self, config, adapter=None):
        self.cfg = config
        self.adapter = adapter or ConfigFileAdapter(
            config["config_path"], config["backup_dir"],
            owner_uid=config.get("owner_uid", 0), owner_gid=config.get("owner_gid", 0),
            max_bytes=config.get("max_config_bytes", MAX_CONFIG_BYTES_DEFAULT))
        self._sock = None
        self._stop = False

    # ---- validation helpers -------------------------------------------------
    @staticmethod
    def _sha(value, field):
        if not isinstance(value, str) or not _SHA_RE.match(value):
            raise TransactionError("BROKER_REQUEST_INVALID", field + " must be a sha256 hex digest")
        return value

    def _check_proxy(self, req):
        name = req.get("proxy_name")
        if not isinstance(name, str) or name != self.cfg["proxy_name"]:
            raise TransactionError("BROKER_TARGET_MISMATCH", "requested proxy is not the broker-managed proxy")
        return name

    def _check_endpoint(self, req):
        server = req.get("server")
        port = req.get("port")
        if not isinstance(server, str) or not server:
            raise TransactionError("CANDIDATE_ENDPOINT_INVALID", "candidate server is invalid")
        if type(port) is not int or port < 1 or port > 65535:
            raise TransactionError("CANDIDATE_ENDPOINT_INVALID", "candidate port is invalid")
        return server, port

    def _check_tx_key(self, req):
        tx_key = req.get("tx_key")
        if not isinstance(tx_key, str) or not _TX_KEY_RE.match(tx_key):
            raise TransactionError("BROKER_REQUEST_INVALID", "tx_key is invalid")
        return tx_key

    # ---- operations ---------------------------------------------------------
    def _op_status(self, req):
        snap = self.adapter.inspect_config()
        return {
            "broker_version": BROKER_VERSION,
            "config_path": self.cfg["config_path"],
            "proxy_name": self.cfg["proxy_name"],
            "sha256": snap["sha256"],
            "size": len(snap["bytes"]),
            "mode": snap["mode"],
            "uid": snap["uid"],
            "gid": snap["gid"],
        }

    def _op_preview(self, req):
        proxy_name = self._check_proxy(req)
        server, port = self._check_endpoint(req)
        snap = self.adapter.inspect_config()
        expected = req.get("expected_sha256")
        if expected is not None:
            self._sha(expected, "expected_sha256")
            if snap["sha256"] != expected:
                raise TransactionError("CONFIG_CHANGED_EXTERNALLY", "managed configuration changed externally")
        patch = patch_proxy_endpoint(snap["text"], proxy_name, server, port)
        return {
            "original_sha256": snap["sha256"],
            "candidate_sha256": patch["candidate_sha256"],
            "diff_paths": patch["diff_paths"],
            "old_server": patch["old_server"],
            "old_port": patch["old_port"],
            "new_server": patch["new_server"],
            "new_port": patch["new_port"],
        }

    def _op_backup(self, req):
        tx_key = self._check_tx_key(req)
        expected = self._sha(req.get("expected_sha256"), "expected_sha256")
        snap = self.adapter.inspect_config()
        if snap["sha256"] != expected:
            raise TransactionError("CONFIG_CHANGED_EXTERNALLY", "managed configuration changed externally")
        backup_path, backup_sha = self.adapter.create_backup(snap["bytes"], tx_key)
        if backup_sha != expected:
            raise TransactionError("BACKUP_VERIFY_FAILED", "backup checksum does not match current configuration")
        return {"backup_path": backup_path, "backup_sha256": backup_sha, "original_sha256": expected}

    def _op_apply(self, req):
        tx_key = self._check_tx_key(req)
        proxy_name = self._check_proxy(req)
        server, port = self._check_endpoint(req)
        expected = self._sha(req.get("expected_sha256"), "expected_sha256")
        backup_path = os.path.join(self.cfg["backup_dir"], "tx-%s.yaml.bak" % tx_key)
        self.adapter.load_backup(backup_path, expected)
        snap = self.adapter.inspect_config()
        if snap["sha256"] != expected:
            raise TransactionError("CONFIG_CHANGED_EXTERNALLY", "managed configuration changed externally")
        patch = patch_proxy_endpoint(snap["text"], proxy_name, server, port)
        self.adapter.write_candidate(patch["candidate_text"], expected, snap["mode"], snap["uid"], snap["gid"])
        if self.adapter.read_sha256() != patch["candidate_sha256"]:
            raise TransactionError("CONFIG_READBACK_MISMATCH", "candidate readback mismatch after apply")
        return {
            "original_sha256": expected,
            "candidate_sha256": patch["candidate_sha256"],
            "diff_paths": patch["diff_paths"],
            "old_server": patch["old_server"],
            "old_port": patch["old_port"],
            "new_server": patch["new_server"],
            "new_port": patch["new_port"],
        }

    def _op_restore(self, req):
        backup_path = req.get("backup_path")
        if not isinstance(backup_path, str) or not os.path.isabs(backup_path) or _has_control(backup_path):
            raise TransactionError("ROLLBACK_BACKUP_MISSING", "backup path is invalid")
        backup_norm = os.path.normpath(backup_path)
        expected_dir = os.path.normpath(self.cfg["backup_dir"])
        if os.path.dirname(backup_norm) != expected_dir or not _BACKUP_NAME_RE.match(os.path.basename(backup_norm)):
            raise TransactionError("ROLLBACK_BACKUP_MISSING", "backup path is outside the managed backup directory")
        original = self._sha(req.get("original_sha256"), "original_sha256")
        allowed = req.get("allowed_current_sha256")
        if (not isinstance(allowed, list) or not allowed or len(allowed) > 4
                or any(not isinstance(item, str) or not _SHA_RE.match(item) for item in allowed)):
            raise TransactionError("BROKER_REQUEST_INVALID", "allowed_current_sha256 is invalid")
        backup_bytes = self.adapter.load_backup(backup_norm, original)
        current = self.adapter.read_sha256()
        if current not in allowed:
            raise TransactionError("CONFIG_CHANGED_EXTERNALLY", "managed configuration changed externally")
        self.adapter.restore_backup(backup_bytes, original, mode=None)
        if self.adapter.read_sha256() != original:
            raise TransactionError("ROLLBACK_RESTORE_FAILED", "rollback readback mismatch")
        return {"restored_sha256": original}

    def _op_read_sha(self, req):
        return {"sha256": self.adapter.read_sha256()}

    def handle_request(self, req, peer_uid):
        if peer_uid != self.cfg["allowed_uid"]:
            raise TransactionError("BROKER_PEER_DENIED", "peer uid is not allowed to use the config broker")
        if type(req) is not dict:
            raise TransactionError("BROKER_REQUEST_INVALID", "request must be a JSON object")
        op = req.get("op")
        if op == "status":
            return self._op_status(req)
        if op == "preview":
            return self._op_preview(req)
        if op == "backup":
            return self._op_backup(req)
        if op == "apply":
            return self._op_apply(req)
        if op == "restore":
            return self._op_restore(req)
        if op == "read_sha":
            return self._op_read_sha(req)
        raise TransactionError("BROKER_UNKNOWN_OPERATION", "unknown broker operation")

    # ---- socket lifecycle ---------------------------------------------------
    def bind(self):
        path = self.cfg["socket_path"]
        parent = os.path.dirname(path)
        if not parent or not os.path.isdir(parent) or os.path.islink(parent):
            raise TransactionError("BROKER_SOCKET_DIR_INVALID", "socket directory is unavailable")
        if os.path.lexists(path):
            try:
                st = os.lstat(path)
            except OSError:
                raise TransactionError("BROKER_SOCKET_PATH_UNSAFE", "socket path is unavailable") from None
            if not stat.S_ISSOCK(st.st_mode):
                raise TransactionError("BROKER_SOCKET_PATH_UNSAFE", "socket path exists and is not a socket")
            try:
                os.unlink(path)
            except OSError:
                raise TransactionError("BROKER_SOCKET_PATH_UNSAFE", "cannot replace stale socket") from None
        expected_uid = os.geteuid()
        expected_gid = None
        group = self.cfg.get("socket_group")
        if group:
            try:
                expected_gid = grp.getgrnam(group).gr_gid
            except KeyError:
                raise TransactionError("BROKER_SOCKET_GROUP_UNKNOWN", "socket group does not exist") from None
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        bound = False
        try:
            sock.bind(path)
            bound = True
            if expected_gid is not None:
                try:
                    st = os.lstat(path)
                except OSError:
                    raise TransactionError("BROKER_SOCKET_VERIFY_FAILED", "socket metadata is unavailable") from None
                if st.st_uid != expected_uid or st.st_gid != expected_gid:
                    try:
                        os.chown(path, expected_uid, expected_gid)
                    except OSError:
                        raise TransactionError(
                            "BROKER_SOCKET_CHOWN_FAILED",
                            "cannot set socket ownership without CAP_CHOWN; run the unit with Group=<socket group>") from None
            try:
                os.chmod(path, self.cfg.get("socket_mode", 0o660))
            except OSError:
                raise TransactionError("BROKER_SOCKET_VERIFY_FAILED", "cannot set socket mode") from None
            try:
                st = os.lstat(path)
            except OSError:
                raise TransactionError("BROKER_SOCKET_VERIFY_FAILED", "socket metadata is unavailable") from None
            expected_mode = self.cfg.get("socket_mode", 0o660) & 0o777
            if (not stat.S_ISSOCK(st.st_mode) or st.st_uid != expected_uid
                    or (expected_gid is not None and st.st_gid != expected_gid)
                    or stat.S_IMODE(st.st_mode) != expected_mode):
                raise TransactionError("BROKER_SOCKET_VERIFY_FAILED", "socket metadata verification failed")
            sock.listen(8)
            sock.settimeout(0.5)
        except Exception:
            try:
                sock.close()
            except OSError:
                pass
            if bound:
                try:
                    os.unlink(path)
                except OSError:
                    pass
            raise
        self._sock = sock

    def close(self):
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    def stop(self):
        self._stop = True

    def _handle_conn(self, conn):
        try:
            _pid, uid, _gid = peer_credentials(conn)
        except TransactionError as exc:
            self._send(conn, {"ok": False, "error": {"code": exc.code, "message": exc.message}})
            return
        raw = bytearray()
        try:
            while len(raw) <= MAX_REQUEST_BYTES:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                raw.extend(chunk)
                if b"\n" in raw:
                    break
        except OSError:
            return
        if len(raw) > MAX_REQUEST_BYTES:
            self._send(conn, {"ok": False, "error": {"code": "BROKER_REQUEST_TOO_LARGE", "message": "request is too large"}})
            return
        line = bytes(raw).split(b"\n", 1)[0].strip()
        if not line:
            self._send(conn, {"ok": False, "error": {"code": "BROKER_REQUEST_INVALID", "message": "empty request"}})
            return
        try:
            req = strict_json_loads(line.decode("utf-8"), "BROKER")
        except (UnicodeDecodeError, ConfigError):
            self._send(conn, {"ok": False, "error": {"code": "BROKER_REQUEST_INVALID", "message": "request is not valid JSON"}})
            return
        try:
            result = self.handle_request(req, uid)
            self._send(conn, {"ok": True, "result": result})
        except TransactionError as exc:
            self._send(conn, {"ok": False, "error": {"code": exc.code, "message": exc.message}})
        except Exception:
            self._send(conn, {"ok": False, "error": {"code": "BROKER_INTERNAL_ERROR", "message": "internal broker error"}})

    @staticmethod
    def _send(conn, payload):
        try:
            data = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
            if len(data) > MAX_RESPONSE_BYTES:
                data = json.dumps({"ok": False, "error": {"code": "BROKER_RESPONSE_TOO_LARGE",
                                                          "message": "response is too large"}}).encode("utf-8")
            conn.sendall(data + b"\n")
        except OSError:
            pass

    def serve_forever(self):
        if self._sock is None:
            self.bind()
        while not self._stop:
            try:
                conn, _addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                conn.settimeout(DEFAULT_TIMEOUT_S)
                self._handle_conn(conn)
            finally:
                try:
                    conn.close()
                except OSError:
                    pass


class ConfigBrokerClient:
    """Client used by unprivileged WEM to talk to the root config broker."""

    def __init__(self, socket_path, timeout_s=DEFAULT_TIMEOUT_S, max_response_bytes=MAX_RESPONSE_BYTES):
        if not isinstance(socket_path, str) or not os.path.isabs(socket_path) or _has_control(socket_path):
            raise TransactionError("BROKER_SOCKET_INVALID", "broker socket path is invalid")
        self.socket_path = socket_path
        self.timeout_s = float(timeout_s)
        self.max_response_bytes = int(max_response_bytes)

    def request(self, payload):
        if type(payload) is not dict:
            raise TransactionError("BROKER_REQUEST_INVALID", "broker request must be an object")
        try:
            raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        except (TypeError, ValueError):
            raise TransactionError("BROKER_REQUEST_INVALID", "broker request is not serializable") from None
        if len(raw) > MAX_REQUEST_BYTES:
            raise TransactionError("BROKER_REQUEST_TOO_LARGE", "broker request is too large")
        sock = None
        try:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.settimeout(self.timeout_s)
            try:
                sock.connect(self.socket_path)
            except OSError:
                raise TransactionError("BROKER_UNAVAILABLE", "config broker is unavailable") from None
            sock.sendall(raw + b"\n")
            buf = bytearray()
            while len(buf) <= self.max_response_bytes:
                try:
                    chunk = sock.recv(4096)
                except socket.timeout:
                    raise TransactionError("BROKER_TIMEOUT", "config broker request timed out") from None
                if not chunk:
                    break
                buf.extend(chunk)
                if b"\n" in buf:
                    break
            if len(buf) > self.max_response_bytes:
                raise TransactionError("BROKER_RESPONSE_TOO_LARGE", "config broker response is too large")
            line = bytes(buf).split(b"\n", 1)[0].strip()
            try:
                resp = strict_json_loads(line.decode("utf-8"), "BROKER")
            except (UnicodeDecodeError, ConfigError):
                raise TransactionError("BROKER_PROTOCOL_ERROR", "config broker response is invalid") from None
            if type(resp) is not dict or type(resp.get("ok")) is not bool:
                raise TransactionError("BROKER_PROTOCOL_ERROR", "config broker response is invalid")
            if not resp["ok"]:
                err = resp.get("error") if type(resp.get("error")) is dict else {}
                code = err.get("code") if isinstance(err.get("code"), str) and err.get("code") else "BROKER_ERROR"
                message = err.get("message") if isinstance(err.get("message"), str) else "config broker error"
                raise TransactionError(code, message)
            result = resp.get("result")
            if type(result) is not dict:
                raise TransactionError("BROKER_PROTOCOL_ERROR", "config broker result is invalid")
            return result
        except TransactionError:
            raise
        except OSError:
            raise TransactionError("BROKER_UNAVAILABLE", "config broker is unavailable") from None
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass


def main(argv=None):
    parser = argparse.ArgumentParser(prog="wem-config-broker", description="WEM privileged config broker")
    parser.add_argument("--config", required=True, help="root-owned broker configuration JSON")
    args = parser.parse_args(argv)
    server = None
    try:
        cfg = load_broker_config(args.config, require_root_owner=(os.geteuid() == 0))
        server = ConfigBrokerServer(cfg)
        server.bind()
        try:
            sd_notify("READY=1\nSTATUS=WEM config broker ready\nMAINPID=%d" % os.getpid())
        except TransactionError:
            server.close()
            raise
    except TransactionError as exc:
        print("error: %s: %s" % (exc.code, exc.message), file=sys.stderr)
        return 2
    def _stop(_signum, _frame):
        server.stop()
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    try:
        server.serve_forever()
    finally:
        server.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
