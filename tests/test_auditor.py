"""Unit and integration tests. Run: python3 -m pytest -v"""
import copy
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import app as dashboard
import auditor
import compliance
import config_parser
from router_simulator import Simulator

TESTS = Path(__file__).resolve().parent


def sample(name):
    return (TESTS / f"sample_{name}.xml").read_text(encoding="utf-8")


class YangModelTests(unittest.TestCase):
    """The rules come from the YANG file, not from the Python code."""

    @classmethod
    def setUpClass(cls):
        cls.rules = compliance.load_model()

    def test_rules_are_read_from_the_module(self):
        rule = self.rules["system"]["hostname"]
        self.assertTrue(rule["mandatory"])
        self.assertEqual(rule["severity"], "high")
        self.assertEqual(rule["patterns"], ["CSR1kv(-[A-Za-z0-9]+)*"])

    def test_hostname_pattern(self):
        rule = self.rules["system"]["hostname"]
        self.assertIsNone(compliance.check_value(rule, "CSR1kv-L1"))
        self.assertIsNotNone(compliance.check_value(rule, "Router"))

    def test_missing_mandatory_value(self):
        self.assertIn("Required", compliance.check_value(
            self.rules["interface"]["description"], None))

    def test_description_length(self):
        self.assertIn("5 to 200", compliance.check_value(
            self.rules["interface"]["description"], "x"))

    def test_ipv4_typedef_is_followed(self):
        rule = self.rules["interface"]["ipv4-address"]
        self.assertIsNone(compliance.check_value(rule, "10.100.1.1"))
        self.assertIsNotNone(compliance.check_value(rule, "10.100.1.999"))

    def test_baseline_that_breaks_the_model_is_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            bad = Path(folder) / "baseline.json"
            bad.write_text(compliance.BASELINE_FILE.read_text().replace(
                "CSR1kv-L1", "Router"))
            with self.assertRaises(ValueError):
                compliance.load_baseline(self.rules, bad)


class ParserTests(unittest.TestCase):
    def test_running_config_is_parsed(self):
        config = config_parser.parse_running_config(sample("compliant"))
        self.assertEqual(config["system"]["hostname"], "CSR1kv-L1")
        self.assertIs(config["services"]["http-server"], False)
        self.assertEqual(config["interface"][1]["ipv4-address"], "10.100.1.1")

    def test_reply_without_config_is_an_error(self):
        with self.assertRaises(ValueError):
            config_parser.parse_running_config("<data/>")

    def test_passwords_are_hidden(self):
        shown = config_parser.redact(sample("compliant"))
        self.assertNotIn("cisco123!", shown)
        self.assertIn("***hidden***", shown)

    def test_fix_payload_escapes_xml(self):
        baseline = {"interface": [{"name": "Gi1", "description": "A & B <link>"}]}
        payload = config_parser.build_fix("interface[Gi1]/description", baseline)
        self.assertIn("A &amp; B &lt;link&gt;", payload)


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.rules = compliance.load_model()
        self.baseline = compliance.load_baseline(self.rules)
        self.good = config_parser.parse_running_config(sample("compliant"))

    def findings(self, config):
        return {f["path"]: f for f in
                compliance.audit(self.rules, self.baseline, config)["findings"]}

    def test_compliant_router_has_no_findings(self):
        report = compliance.audit(self.rules, self.baseline, self.good)
        self.assertTrue(report["compliant"])
        self.assertEqual(report["passed"], report["checks"])

    def test_every_seeded_discrepancy_is_found(self):
        config = config_parser.parse_running_config(sample("drifted"))
        self.assertEqual(set(self.findings(config)), {
            "system/hostname", "services/http-server",
            "interface[GigabitEthernet1]/description",
            "interface[Loopback100]/enabled", "interface[Loopback999]"})

    def test_valid_but_unapproved_value_is_baseline_drift(self):
        config = copy.deepcopy(self.good)
        config["system"]["hostname"] = "CSR1kv-LAB"
        self.assertEqual(self.findings(config)["system/hostname"]["kind"], "Baseline")

    def test_rule_break_is_reported_as_yang(self):
        config = copy.deepcopy(self.good)
        config["system"]["hostname"] = "Router"
        self.assertEqual(self.findings(config)["system/hostname"]["kind"], "YANG rule")

    def test_missing_interface_is_not_fixable_by_l1(self):
        config = copy.deepcopy(self.good)
        config["interface"].pop()
        finding = self.findings(config)["interface[Loopback100]"]
        self.assertFalse(finding["fixable"])


class AlertTests(unittest.TestCase):
    """What the audit runner hands to webex_notifier.py."""

    def report(self, name):
        rules = compliance.load_model()
        result = compliance.audit(rules, compliance.load_baseline(rules),
                                  config_parser.parse_running_config(sample(name)))
        result.update(id=1, device="Router", simulator=False)
        return result

    @mock.patch("webex_notifier.send_webex_alert", return_value=(True, "HTTP 200"))
    def test_discrepancies_are_sent(self, send):
        self.assertEqual(auditor._alert(self.report("drifted"))["status"], "sent")
        message = send.call_args.args[0]
        self.assertIn("**Total discrepancies:** 5", message)
        self.assertIn("system/hostname", message)

    @mock.patch("webex_notifier.send_webex_alert")
    def test_compliant_router_sends_nothing(self, send):
        self.assertEqual(auditor._alert(self.report("compliant"))["status"], "not_needed")
        send.assert_not_called()

    @mock.patch("webex_notifier.send_webex_alert",
                return_value=(False, "Unable to connect to the Webex API"))
    def test_no_internet_does_not_crash(self, _send):
        self.assertEqual(auditor._alert(self.report("drifted"))["status"], "failed")


class EndToEndTests(unittest.TestCase):
    """Dashboard -> ncclient -> SSH -> NETCONF server, and back."""

    def setUp(self):
        self.simulator = Simulator(port=0).start()
        self.addCleanup(self.simulator.stop)
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        env = {"DEVICE_HOST": "127.0.0.1", "DEVICE_PORT": str(self.simulator.port),
               "DEVICE_USER": "cisco", "DEVICE_PASS": "cisco123!",
               "WEBEX_TOKEN": "", "WEBEX_ROOM_ID": ""}
        for patch in (mock.patch.dict(os.environ, env),
                      mock.patch.object(auditor, "REPORT_DIR", Path(folder.name))):
            patch.start()
            self.addCleanup(patch.stop)
        self.client = dashboard.app.test_client()

    def post(self, url, body, **kwargs):
        return self.client.post(url, json=body, headers={"X-Auditor": "dashboard"}, **kwargs)

    def test_audit_restore_audit(self):
        report = self.post("/api/audit", {}).get_json()
        self.assertEqual(len(report["findings"]), 5)
        self.assertTrue(report["simulator"])
        for finding in report["findings"]:
            if finding["fixable"]:
                reply = self.post("/api/restore", {"path": finding["path"]})
                self.assertEqual(reply.status_code, 200, finding["path"])
        after = self.post("/api/audit", {}).get_json()
        self.assertEqual([f["path"] for f in after["findings"]], ["interface[Loopback999]"])
        self.assertEqual(after["id"], 2)

    def test_unapproved_interface_cannot_be_restored_by_l1(self):
        reply = self.post("/api/restore", {"path": "interface[Loopback999]"})
        self.assertEqual(reply.status_code, 400)

    def test_wrong_password_gives_a_clear_message(self):
        with mock.patch.dict(os.environ, {"DEVICE_PASS": "wrong"}):
            reply = self.post("/api/audit", {})
        self.assertEqual(reply.status_code, 502)
        self.assertIn("rejected the login", reply.get_json()["error"])

    def test_router_offline_gives_a_clear_message(self):
        with mock.patch.dict(os.environ, {"DEVICE_PORT": "1"}):
            reply = self.post("/api/audit", {})
        self.assertIn("Could not open a NETCONF session", reply.get_json()["error"])

    def test_other_websites_cannot_trigger_changes(self):
        self.assertEqual(self.client.post("/api/restore", json={}).status_code, 403)


if __name__ == "__main__":
    unittest.main()