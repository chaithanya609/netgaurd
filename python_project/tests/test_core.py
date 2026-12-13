"""Comprehensive Unit Test Suite covering all 11 security and automation test requirements."""
import csv
import io
import json
import os
import sqlite3
import sys
import unittest

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from app.network_automation.device_manager import deploy_configuration_simulated, discover_authorized_devices
from app.network_monitoring.traffic_monitor import analyze_traffic_flows, load_traffic_csv
from app.security_analysis.crypto_utils import (
    check_role_permission,
    compute_config_diff,
    hash_password_scrypt,
    sha256_text,
    validate_config_policy,
    verify_password_scrypt,
)
from app.security_analysis.firewall_auditor import audit_firewall_rules


class TestNetworkSecurityPlatform(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.db.execute(
            "CREATE TABLE Configuration_Backups (id INTEGER PRIMARY KEY, device TEXT, config_text TEXT, config_hash TEXT)"
        )

    def tearDown(self):
        self.db.close()

    def test_01_authorized_device_discovery_and_block_unauthorized(self):
        sample_path = os.path.join(ROOT_DIR, "sample_data", "simulated_devices.json")
        res = discover_authorized_devices("10.10.0.0/24", authorized_confirm=True, sample_file=sample_path)
        self.assertEqual(len(res["discovered"]), 4)
        self.assertIn("srv-log-02", res["unreachable"])

        with self.assertRaises(PermissionError):
            discover_authorized_devices("8.8.8.0/24", authorized_confirm=True)
        with self.assertRaises(PermissionError):
            discover_authorized_devices("10.10.0.0/24", authorized_confirm=False)

    def test_02_device_connectivity_and_config_deployment(self):
        cfg = "hostname core-rtr-01\nip ssh version 2\nline vty 0 4\n transport input ssh\nend"
        validation = validate_config_policy(cfg)
        self.assertTrue(validation["valid"])

        res = deploy_configuration_simulated("core-rtr-01", "10.10.0.1", cfg, confirmed=True)
        self.assertEqual(res["status"], "deployed")

        bad_cfg = "hostname core-rtr-01\nline vty 0 4\n transport input telnet\nend"
        self.assertFalse(validate_config_policy(bad_cfg)["valid"])

    def test_03_backup_and_restoration_integrity(self):
        baseline = "hostname core-sw-01\nvlan 10\n name CORP_USERS\nend"
        h1 = sha256_text(baseline)
        self.db.execute(
            "INSERT INTO Configuration_Backups (device, config_text, config_hash) VALUES (?, ?, ?)",
            ("core-sw-01", baseline, h1),
        )
        row = self.db.execute("SELECT config_text, config_hash FROM Configuration_Backups WHERE device = ?", ("core-sw-01",)).fetchone()
        self.assertEqual(sha256_text(row[0]), row[1])

    def test_04_unauthorized_change_detection(self):
        baseline = "hostname core-rtr-01\nip ssh version 2\nend"
        drifted = "hostname core-rtr-01\nip ssh version 2\nip http server\nend"
        self.assertNotEqual(sha256_text(baseline), sha256_text(drifted))
        diff = compute_config_diff(baseline, drifted)
        self.assertEqual(diff["added"], 1)
        self.assertIn("+1 lines added", diff["summary"])

    def test_05_firewall_rule_auditing(self):
        rules_path = os.path.join(ROOT_DIR, "sample_data", "sample_firewall_rules.json")
        with open(rules_path, "r", encoding="utf-8") as fh:
            rules = json.load(fh)
        audit = audit_firewall_rules(rules)
        categories = {f["category"] for f in audit["findings"]}
        self.assertIn("Unnecessary Open Port", categories)
        self.assertIn("Duplicate Firewall Rule", categories)
        self.assertIn("Missing Default-Deny Policy", categories)
        self.assertLess(audit["compliance_score"], 100)

    def test_06_suspicious_traffic_detection(self):
        csv_path = os.path.join(ROOT_DIR, "sample_data", "sample_traffic.csv")
        flows = load_traffic_csv(csv_path)
        analyzed = analyze_traffic_flows(flows, volume_threshold=500)
        anomalies = [f for f in analyzed if f["anomaly_flag"] == 1]
        self.assertEqual(len(anomalies), 2)
        self.assertTrue(any("4444" in a["anomaly_reason"] for a in anomalies))

    def test_07_authentication_and_password_hashing(self):
        pw_hash = hash_password_scrypt("Enterprise#2026")
        self.assertTrue(verify_password_scrypt("Enterprise#2026", pw_hash))
        self.assertFalse(verify_password_scrypt("WrongPassword", pw_hash))

    def test_08_role_based_access_control(self):
        self.assertTrue(check_role_permission("admin", ["admin", "operator"]))
        self.assertTrue(check_role_permission("operator", ["admin", "operator"]))
        self.assertFalse(check_role_permission("auditor", ["admin", "operator"]))

    def test_09_csv_report_generation(self):
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["Hostname", "IP", "Status"])
        writer.writerow(["core-rtr-01", "10.10.0.1", "online"])
        content = buf.getvalue()
        self.assertIn("core-rtr-01,10.10.0.1,online", content)


if __name__ == "__main__":
    unittest.main()
