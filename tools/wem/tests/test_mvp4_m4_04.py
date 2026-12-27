"""WEM-M4-04 tests: atomic write hardening (F02-F04) and broker startup (F01)."""
import hashlib
import json
import os
import shutil
import socket
import stat
import tempfile
import unittest
from unittest import mock

import grp
import helpers_m4 as h4
from wem import apply_adapter as aa
from wem import storage
from wem.apply_adapter import ConfigFileAdapter
from wem.config import load_config
from wem.config_broker import ConfigBrokerServer, sd_notify
from wem.models import TransactionError
from wem.transaction import run_maintenance_transaction
from wem.yaml_config import patch_proxy_endpoint

BASE = h4.BASE


class BrokerStartupTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wem-m4-04-startup-")
        self.sharnesses = []

    def tearDown(self):
        for s in self.sharnesses:
            try:
                s.close()
            except Exception:
                pass
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _cfg(self, socket_group=None, socket_path=None):
        return {
            "schema_version": 1,
            "socket_path": socket_path or os.path.join(self.tmp, "broker.sock"),
            "socket_mode": 0o660,
            "socket_group": socket_group,
            "allowed_uid": os.getuid(),
            "config_path": os.path.join(self.tmp, "config.yaml"),
            "proxy_name": "WG-A",
            "backup_dir": os.path.join(self.tmp, "backups"),
            "owner_uid": os.geteuid(),
            "owner_gid": os.getegid(),
            "max_config_bytes": 4194304,
        }

    def test_bind_verifies_socket_and_replaces_stale_socket(self):
        path = os.path.join(self.tmp, "broker.sock")
        stale = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        stale.bind(path)
        stale.close()
        server = ConfigBrokerServer(self._cfg(socket_path=path))
        self.sharnesses.append(server)
        server.bind()
        st = os.lstat(path)
        self.assertTrue(stat.S_ISSOCK(st.st_mode))
        self.assertEqual(st.st_uid, os.geteuid())
        self.assertEqual(stat.S_IMODE(st.st_mode), 0o660)
        server.close()
        os.unlink(path)

    def test_bind_refuses_non_socket_path(self):
        path = os.path.join(self.tmp, "not-a-socket")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("x")
        server = ConfigBrokerServer(self._cfg(socket_path=path))
        with self.assertRaises(TransactionError) as ctx:
            server.bind()
        self.assertEqual(ctx.exception.code, "BROKER_SOCKET_PATH_UNSAFE")
        self.assertTrue(os.path.isfile(path))

    def test_bind_chown_to_member_group_and_failure_cleanup(self):
        # Member supplementary group: real chown succeeds without CAP_CHOWN.
        member_gid = None
        for gid in os.getgroups():
            if gid != os.getegid():
                try:
                    name = grp.getgrgid(gid).gr_name
                    member_gid = gid
                    break
                except KeyError:
                    continue
        if member_gid is not None:
            path = os.path.join(self.tmp, "member.sock")
            server = ConfigBrokerServer(self._cfg(socket_group=name, socket_path=path))
            self.sharnesses.append(server)
            server.bind()
            st = os.lstat(path)
            self.assertEqual(st.st_gid, member_gid)
            self.assertEqual(stat.S_IMODE(st.st_mode), 0o660)
            server.close()
            os.unlink(path)
        # Non-member root group: chown fails closed, socket is cleaned up.
        path2 = os.path.join(self.tmp, "denied.sock")
        server2 = ConfigBrokerServer(self._cfg(socket_group="root", socket_path=path2))
        self.sharnesses.append(server2)
        with self.assertRaises(TransactionError) as ctx:
            server2.bind()
        self.assertEqual(ctx.exception.code, "BROKER_SOCKET_CHOWN_FAILED")
        self.assertFalse(os.path.exists(path2))

    def test_sd_notify_readiness_datagram(self):
        notify_path = os.path.join(self.tmp, "notify.sock")
        recv = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        recv.bind(notify_path)
        recv.settimeout(2.0)
        try:
            with mock.patch.dict(os.environ, {"NOTIFY_SOCKET": notify_path}, clear=False):
                self.assertTrue(sd_notify("READY=1\nSTATUS=test"))
            data = recv.recv(4096).decode("utf-8")
            self.assertIn("READY=1", data)
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("NOTIFY_SOCKET", None)
                self.assertFalse(sd_notify("READY=1"))
            with mock.patch.dict(os.environ, {"NOTIFY_SOCKET": os.path.join(self.tmp, "missing.sock")}, clear=False):
                with self.assertRaises(TransactionError) as ctx:
                    sd_notify("READY=1")
                self.assertEqual(ctx.exception.code, "BROKER_NOTIFY_FAILED")
        finally:
            recv.close()


class AtomicWriteHardeningTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wem-m4-04-atomic-")
        self.servers = []

    def tearDown(self):
        for s in self.servers:
            s.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _adapter(self, name="cfg", text=None, mode=0o600):
        d = os.path.join(self.tmp, name)
        os.makedirs(d, 0o700)
        path = h4.write_yaml(d, name="mihomo.yaml", text=text, mode=mode)
        adapter = ConfigFileAdapter(path, os.path.join(d, "backups"))
        return adapter, path, d

    def _temp_files(self, directory):
        return [n for n in os.listdir(directory) if n.startswith(".wem-tx-") and n.endswith(".tmp")]

    def _candidate(self, adapter):
        snap = adapter.inspect_config()
        patch = patch_proxy_endpoint(snap["text"], "WG-A", "198.51.100.10", 2409)
        return snap, patch

    def test_fchmod_and_fchown_failure_fail_closed_and_cleanup(self):
        adapter, path, d = self._adapter("meta")
        original = h4.read_bytes(path)
        snap, patch = self._candidate(adapter)
        for target, code in (("wem.apply_adapter.os.fchmod", "CONFIG_METADATA_FAILED"),
                             ("wem.apply_adapter.os.fchown", "CONFIG_METADATA_FAILED")):
            with mock.patch(target, side_effect=OSError(1, "denied")):
                with self.assertRaises(TransactionError) as ctx:
                    adapter.write_candidate(patch["candidate_text"], snap["sha256"],
                                            snap["mode"], snap["uid"], snap["gid"])
            self.assertEqual(ctx.exception.code, code)
            self.assertEqual(h4.read_bytes(path), original)
            self.assertEqual(self._temp_files(d), [])
        # Silent no-op fchmod must be caught by fstat metadata verification.
        with mock.patch("wem.apply_adapter.os.fchmod", lambda fd, m: None):
            with self.assertRaises(TransactionError) as ctx:
                adapter.write_candidate(patch["candidate_text"], snap["sha256"],
                                        0o640, snap["uid"], snap["gid"])
        self.assertEqual(ctx.exception.code, "CONFIG_METADATA_MISMATCH")
        self.assertEqual(h4.read_bytes(path), original)
        self.assertEqual(self._temp_files(d), [])

    def test_fsync_failure_fails_closed_and_cleans_temp(self):
        adapter, path, d = self._adapter("fsync")
        original = h4.read_bytes(path)
        snap, patch = self._candidate(adapter)
        with mock.patch("wem.apply_adapter.os.fsync", side_effect=OSError(5, "io")):
            with self.assertRaises(TransactionError) as ctx:
                adapter.write_candidate(patch["candidate_text"], snap["sha256"],
                                        snap["mode"], snap["uid"], snap["gid"])
        self.assertEqual(ctx.exception.code, "CONFIG_FSYNC_FAILED")
        self.assertEqual(h4.read_bytes(path), original)
        self.assertEqual(self._temp_files(d), [])

    def test_short_write_zero_write_and_eintr(self):
        adapter, path, d = self._adapter("write")
        snap, patch = self._candidate(adapter)
        real_write = os.write
        # Short writes: 1 byte at a time must still produce the full candidate.
        calls = {"n": 0}

        def short_write(fd, data):
            calls["n"] += 1
            return real_write(fd, data[:1])

        with mock.patch("wem.apply_adapter.os.write", side_effect=short_write):
            adapter.write_candidate(patch["candidate_text"], snap["sha256"],
                                    snap["mode"], snap["uid"], snap["gid"])
        self.assertGreater(calls["n"], 10)
        self.assertEqual(h4.read_sha256(path) if hasattr(h4, "read_sha256") else
                         hashlib.sha256(h4.read_bytes(path)).hexdigest(),
                         patch["candidate_sha256"])
        # Zero write is a failure and the original file stays unchanged.
        adapter2, path2, d2 = self._adapter("zero")
        original2 = h4.read_bytes(path2)
        snap2, patch2 = self._candidate(adapter2)
        with mock.patch("wem.apply_adapter.os.write", lambda fd, data: 0):
            with self.assertRaises(TransactionError) as ctx:
                adapter2.write_candidate(patch2["candidate_text"], snap2["sha256"],
                                         snap2["mode"], snap2["uid"], snap2["gid"])
        self.assertEqual(ctx.exception.code, "CONFIG_WRITE_FAILED")
        self.assertEqual(h4.read_bytes(path2), original2)
        self.assertEqual(self._temp_files(d2), [])
        # EINTR is retried.
        adapter3, path3, d3 = self._adapter("eintr")
        snap3, patch3 = self._candidate(adapter3)
        state = {"first": True}

        def eintr_write(fd, data):
            if state["first"]:
                state["first"] = False
                raise InterruptedError(4, "EINTR")
            return real_write(fd, data)

        with mock.patch("wem.apply_adapter.os.write", side_effect=eintr_write):
            adapter3.write_candidate(patch3["candidate_text"], snap3["sha256"],
                                     snap3["mode"], snap3["uid"], snap3["gid"])
        self.assertEqual(hashlib.sha256(h4.read_bytes(path3)).hexdigest(), patch3["candidate_sha256"])

    def test_final_cas_race_before_replace_preserves_external_edit(self):
        adapter, path, d = self._adapter("cas")
        snap, patch = self._candidate(adapter)
        external_text = h4.make_yaml_text(server="203.0.113.99")
        real_write_all = aa._write_all

        def write_then_external(fd, data, *args, **kwargs):
            res = real_write_all(fd, data, *args, **kwargs)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(external_text)
            os.chmod(path, 0o600)
            return res

        with mock.patch("wem.apply_adapter._write_all", side_effect=write_then_external):
            with self.assertRaises(TransactionError) as ctx:
                adapter.write_candidate(patch["candidate_text"], snap["sha256"],
                                        snap["mode"], snap["uid"], snap["gid"])
        self.assertEqual(ctx.exception.code, "CONFIG_CHANGED_EXTERNALLY")
        self.assertEqual(h4.read_text(path), external_text)
        self.assertEqual(self._temp_files(d), [])

    def test_restore_final_cas_race_and_backup_fail_closed(self):
        adapter, path, d = self._adapter("restore")
        snap, patch = self._candidate(adapter)
        original = h4.read_bytes(path)
        backup_path, backup_sha = adapter.create_backup(original, "11")
        self.assertEqual(backup_sha, snap["sha256"])
        self.assertEqual(os.stat(backup_path).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(backup_path).st_uid, os.geteuid())
        self.assertEqual(os.stat(backup_path).st_gid, os.getegid())
        self.assertEqual(os.stat(os.path.dirname(backup_path)).st_mode & 0o777, 0o700)
        adapter.write_candidate(patch["candidate_text"], snap["sha256"],
                                snap["mode"], snap["uid"], snap["gid"])
        external_text = h4.make_yaml_text(server="203.0.113.100")
        real_write_all = aa._write_all

        def write_then_external(fd, data, *args, **kwargs):
            res = real_write_all(fd, data, *args, **kwargs)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(external_text)
            os.chmod(path, 0o600)
            return res

        with mock.patch("wem.apply_adapter._write_all", side_effect=write_then_external):
            with self.assertRaises(TransactionError) as ctx:
                adapter.restore_backup(original, snap["sha256"],
                                       allowed_current_sha256=[patch["candidate_sha256"], snap["sha256"]])
        self.assertEqual(ctx.exception.code, "CONFIG_CHANGED_EXTERNALLY")
        self.assertEqual(h4.read_text(path), external_text)
        self.assertEqual(self._temp_files(d), [])
        # Backup metadata failure cleans up the partial backup file.
        adapter2, path2, d2 = self._adapter("backup-fail")
        snap2 = adapter2.inspect_config()
        original2 = h4.read_bytes(path2)
        with mock.patch("wem.apply_adapter.os.fchown", side_effect=OSError(1, "denied")):
            with self.assertRaises(TransactionError) as ctx:
                adapter2.create_backup(original2, "12")
        self.assertEqual(ctx.exception.code, "BACKUP_METADATA_FAILED")
        self.assertFalse(os.path.exists(os.path.join(d2, "backups", "tx-12.yaml.bak")))
        with mock.patch("wem.apply_adapter.os.fsync", side_effect=OSError(5, "io")):
            with self.assertRaises(TransactionError) as ctx:
                adapter2.create_backup(original2, "13")
        self.assertEqual(ctx.exception.code, "BACKUP_FSYNC_FAILED")
        self.assertFalse(os.path.exists(os.path.join(d2, "backups", "tx-13.yaml.bak")))

    def test_post_replace_dir_fsync_error_is_reported_and_transaction_rolls_back(self):
        # Direct adapter: file already replaced, but error must be raised (not success/no-change).
        adapter, path, d = self._adapter("dirfsync")
        snap, patch = self._candidate(adapter)
        real_fsync_dir = aa._fsync_dir

        def fail_config_dir(p, code="CONFIG_DIR_FSYNC_FAILED", message="x"):
            if os.path.abspath(p) == os.path.abspath(d):
                raise TransactionError("CONFIG_DIR_FSYNC_FAILED", "cannot fsync configuration directory")
            return real_fsync_dir(p, code, message)

        with mock.patch("wem.apply_adapter._fsync_dir", side_effect=fail_config_dir):
            with self.assertRaises(TransactionError) as ctx:
                adapter.write_candidate(patch["candidate_text"], snap["sha256"],
                                        snap["mode"], snap["uid"], snap["gid"])
        self.assertEqual(ctx.exception.code, "CONFIG_DIR_FSYNC_FAILED")
        self.assertEqual(hashlib.sha256(h4.read_bytes(path)).hexdigest(), patch["candidate_sha256"])
        self.assertEqual(self._temp_files(d), [])

        # Transaction: post-replace error leads to ROLLED_BACK with restored original.
        d2 = os.path.join(self.tmp, "tx-rollback")
        os.makedirs(d2, 0o700)
        yaml_path = h4.write_yaml(d2, mode=0o600)
        server = h4.ActiveMihomoServer(initial_sha=h4.file_sha(yaml_path))
        self.servers.append(server)
        cfg_dict = h4.make_auto_config(
            d2, server.port, yaml_path,
            allowlist=[{"name": "WG-A", "transport": "wireguard", "path_kind": "direct",
                        "profile": "DIRECT-WG", "generation": "g1",
                        "active_endpoint": "198.51.100.1:2408"}])
        cfg = load_config(h4.write_config(d2, cfg_dict))
        h4.seed_failed_proxy(cfg, BASE, endpoint="198.51.100.10:2409")
        original = h4.read_bytes(yaml_path)

        state_tx = {"failed_once": False}

        def fail_config_dir_tx(p, code="CONFIG_DIR_FSYNC_FAILED", message="x"):
            if os.path.abspath(p) == os.path.abspath(d2) and not state_tx["failed_once"]:
                state_tx["failed_once"] = True
                raise TransactionError("CONFIG_DIR_FSYNC_FAILED", "cannot fsync configuration directory")
            return real_fsync_dir(p, code, message)

        with mock.patch("wem.apply_adapter._fsync_dir", side_effect=fail_config_dir_tx):
            r = run_maintenance_transaction(cfg, now_ns=BASE)
        self.assertEqual(r["outcome"], "ROLLED_BACK", r)
        self.assertIn("CONFIG_DIR_FSYNC_FAILED", r["transaction"]["reason_codes"])
        self.assertEqual(h4.read_bytes(yaml_path), original)


if __name__ == "__main__":
    unittest.main()
