"""WEM-M4-05 tests: StateDirectory ownership finding and backup metadata contract."""
import os
import stat
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

import helpers_m4 as h4
from wem.apply_adapter import ConfigFileAdapter
from wem.models import TransactionError

WEM_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class StateDirectoryFindingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wem-m4-05-")
        self.yaml_path = h4.write_yaml(self.tmp, mode=0o600)
        self.backup_dir = os.path.join(self.tmp, "backups")

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_canonical_unit_does_not_delegate_backup_tree_to_state_directory(self):
        unit_path = os.path.join(WEM_ROOT, "systemd", "wem-config-broker.service")
        with open(unit_path, encoding="utf-8") as fh:
            unit = fh.read()
        directives = "\n".join(
            line for line in unit.splitlines() if not line.lstrip().startswith("#"))
        self.assertNotIn("StateDirectory=", directives)
        self.assertNotIn("StateDirectoryMode=", directives)
        self.assertIn("ReadWritePaths=/etc/mihomo /var/lib/wem-broker", unit)
        self.assertIn("StateDirectory finding", unit)
        self.assertIn("root:root 0700", unit)

    def test_deployment_contract_precreates_broker_state_root_root_0700(self):
        doc_path = os.path.join(WEM_ROOT, "docs", "deployment-contract.md")
        with open(doc_path, encoding="utf-8") as fh:
            doc = fh.read()
        self.assertNotIn("StateDirectory=wem-broker", doc)
        self.assertIn("install -d -o root -g root -m 0700 /var/lib/wem-broker", doc)
        self.assertIn("root:root 0700", doc)

    def test_backup_dir_created_0700_and_backup_file_0600_with_owner(self):
        adapter = ConfigFileAdapter(self.yaml_path, self.backup_dir)
        original = h4.read_bytes(self.yaml_path)
        os.makedirs(self.backup_dir, 0o755)
        backup_path, backup_sha = adapter.create_backup(original, "21")
        self.assertEqual(backup_sha, h4.file_sha(self.yaml_path))
        dir_st = os.stat(self.backup_dir)
        self.assertEqual(stat.S_IMODE(dir_st.st_mode), 0o700)
        self.assertEqual(dir_st.st_uid, os.geteuid())
        self.assertEqual(dir_st.st_gid, os.getegid())
        file_st = os.stat(backup_path)
        self.assertEqual(stat.S_IMODE(file_st.st_mode), 0o600)
        self.assertEqual(file_st.st_uid, os.geteuid())
        self.assertEqual(file_st.st_gid, os.getegid())

    def test_load_backup_rejects_wrong_mode(self):
        adapter = ConfigFileAdapter(self.yaml_path, self.backup_dir)
        original = h4.read_bytes(self.yaml_path)
        backup_path, backup_sha = adapter.create_backup(original, "22")
        os.chmod(backup_path, 0o660)
        with self.assertRaises(TransactionError) as ctx:
            adapter.load_backup(backup_path, backup_sha)
        self.assertEqual(ctx.exception.code, "ROLLBACK_BACKUP_METADATA")
        os.chmod(backup_path, 0o600)
        self.assertEqual(adapter.load_backup(backup_path, backup_sha), original)

    def test_load_backup_rejects_wrong_uid_and_gid(self):
        adapter = ConfigFileAdapter(self.yaml_path, self.backup_dir)
        backup_path = os.path.join(self.backup_dir, "tx-23.yaml.bak")
        fake_ok = SimpleNamespace(
            st_mode=stat.S_IFREG | 0o600,
            st_uid=adapter.owner_uid,
            st_gid=adapter.owner_gid,
            st_size=8,
        )
        for field, value in (("st_uid", adapter.owner_uid + 1),
                             ("st_gid", adapter.owner_gid + 1)):
            fake = SimpleNamespace(**fake_ok.__dict__)
            setattr(fake, field, value)
            with mock.patch("wem.apply_adapter.os.lstat", return_value=fake):
                with self.assertRaises(TransactionError) as ctx:
                    adapter.load_backup(backup_path, "0" * 64)
            self.assertEqual(ctx.exception.code, "ROLLBACK_BACKUP_METADATA")


if __name__ == "__main__":
    unittest.main()
