"""Packaging/systemd/operator-doc regression tests for WEM 0.2.0-mvp2."""
import os
import unittest

from wem.config import load_config, validate_config_data

WEM_ROOT = os.path.dirname(os.path.dirname(__file__))


class PackagingDocsTests(unittest.TestCase):
    def test_systemd_templates_hardening_and_exit_semantics(self):
        service_path = os.path.join(WEM_ROOT, "systemd", "wem-monitor.service")
        timer_path = os.path.join(WEM_ROOT, "systemd", "wem-monitor.timer")
        self.assertTrue(os.path.isfile(service_path))
        self.assertTrue(os.path.isfile(timer_path))
        with open(service_path, encoding="utf-8") as fh:
            service = fh.read()
        with open(timer_path, encoding="utf-8") as fh:
            timer = fh.read()
        for needle in (
            "Type=oneshot", "User=wem", "Group=wem",
            "ExecStart=/usr/bin/python3 -m wem monitor once --config /etc/wem/wem.json --live",
            "SuccessExitStatus=0 3", "Restart=no", "TimeoutStartSec=25s",
            "StateDirectory=wem", "StateDirectoryMode=0700", "UMask=0077",
            "NoNewPrivileges=true", "CapabilityBoundingSet=", "ProtectSystem=strict",
            "ProtectHome=true", "ReadWritePaths=/var/lib/wem",
            "ReadOnlyPaths=/etc/wem /opt/wem", "IPAddressDeny=any",
            "IPAddressAllow=127.0.0.1 ::1", "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
        ):
            self.assertIn(needle, service)
        for needle in ("OnBootSec=45s", "OnUnitActiveSec=30s", "AccuracySec=1s",
                       "Persistent=false", "Unit=wem-monitor.service", "WantedBy=timers.target"):
            self.assertIn(needle, timer)
        self.assertFalse(os.path.exists("/etc/systemd/system/wem-monitor.service"))
        self.assertFalse(os.path.exists("/etc/systemd/system/wem-monitor.timer"))

    def test_ee_3proxy_config_and_operator_docs(self):
        cfg_path = os.path.join(WEM_ROOT, "examples", "wem_config_v2_ee_3proxies.json")
        cfg = load_config(cfg_path)
        self.assertEqual(cfg.schema_version, 2)
        self.assertEqual(len(cfg.allowlist), 3)
        for entry in cfg.allowlist:
            self.assertEqual(entry.profile, "DIRECT-WG")
            self.assertEqual(entry.transport, "wireguard")
            self.assertEqual(entry.path_kind, "direct")
            self.assertTrue(entry.name.startswith("WARP-WG-SYNTH-"))
        self.assertEqual(cfg.monitor.exit_group, "SYNTH-EXIT-GROUP")
        for name in ("linux-install.md", "ee-pilot-guide.md", "uninstall-rollback.md", "mvp2-contracts.md"):
            path = os.path.join(WEM_ROOT, "docs", name)
            self.assertTrue(os.path.isfile(path), name)
        with open(os.path.join(WEM_ROOT, "docs", "linux-install.md"), encoding="utf-8") as fh:
            install = fh.read()
        with open(os.path.join(WEM_ROOT, "docs", "ee-pilot-guide.md"), encoding="utf-8") as fh:
            pilot = fh.read()
        with open(os.path.join(WEM_ROOT, "docs", "uninstall-rollback.md"), encoding="utf-8") as fh:
            uninstall = fh.read()
        self.assertIn("NOT PRODUCTION QUALIFIED", install)
        self.assertIn("NOT PRODUCTION QUALIFIED", pilot)
        self.assertIn("NOT PRODUCTION QUALIFIED", uninstall)
        self.assertIn("PRESERVED", uninstall)
        self.assertIn("Preserve", pilot)
        for needle in ("manual", "monitor once", "systemctl", "journalctl", "15 minutes", "12–24 hours",
                       "Stop criteria", "Rollback", "automatic_changes_allowed=false"):
            self.assertIn(needle, pilot)
        self.assertIn("manual", install.lower())
        # synthetic example only; no real production endpoints
        self.assertNotIn("warp", cfg_path.lower())


if __name__ == "__main__":
    unittest.main()
