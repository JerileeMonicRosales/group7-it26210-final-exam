import os
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import MagicMock, patch

from ncclient.operations.errors import TimeoutExpiredError
from ncclient.transport.errors import AuthenticationError, SSHError

import auditor
import netconf_client as NC

ENV_KEYS = ["DEVICE_HOST", "DEVICE_PORT", "DEVICE_USER", "DEVICE_PASS",
            "NC_HOST", "NC_PORT", "NC_USER", "NC_PASS"]
CAPS = [
    "urn:ietf:params:netconf:base:1.1",
    "urn:ietf:params:xml:ns:yang:ietf-interfaces?module=ietf-interfaces&revision=2014-05-08",
    "http://cisco.com/ns/yang/Cisco-IOS-XE-native?module=Cisco-IOS-XE-native&revision=2019-11-01",
]
REPLY = """<rpc-reply xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="1"><data>
<native xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-native"><hostname>CSR1000v</hostname></native>
<interfaces xmlns="urn:ietf:params:xml:ns:yang:ietf-interfaces"><interface><name>Loopback100</name>
<enabled>true</enabled><ipv4 xmlns="urn:ietf:params:xml:ns:yang:ietf-ip"><address><ip>192.168.100.1</ip>
<netmask>255.255.255.0</netmask></address></ipv4></interface></interfaces></data></rpc-reply>"""


@contextmanager
def clean_env(**values):
    with patch.dict(os.environ, {}):
        for key in ENV_KEYS:
            os.environ.pop(key, None)
        os.environ.update(values)
        yield


def fake_session(caps=CAPS, xml=REPLY):
    session = MagicMock()
    session.__enter__.return_value = session
    session.server_capabilities = caps
    session.get_config.return_value = MagicMock(xml=xml)
    return session


class SettingsTests(unittest.TestCase):
    def test_reads_device_variables(self):
        with clean_env(DEVICE_HOST="10.10.20.48", DEVICE_PORT="830", DEVICE_USER="developer", DEVICE_PASS="pw"):
            self.assertEqual(NC.router_settings(),
                             {"host": "10.10.20.48", "port": 830, "username": "developer", "password": "pw"})

    def test_falls_back_to_nc_variables(self):
        with clean_env(NC_HOST="192.168.56.101", NC_USER="cisco", NC_PASS="pw"):
            s = NC.router_settings()
            self.assertEqual((s["host"], s["port"], s["username"]), ("192.168.56.101", 830, "cisco"))

    def test_lab_defaults_without_password(self):
        with clean_env():
            self.assertEqual(NC.router_settings(),
                             {"host": "192.168.56.101", "port": 830, "username": "cisco", "password": None})

    def test_dashboard_address_format(self):
        with clean_env(NC_HOST="127.0.0.1", NC_PORT="8300"):
            self.assertEqual("{host}:{port}".format(**NC.router_settings()), "127.0.0.1:8300")

    def test_arguments_override_environment(self):
        with clean_env(DEVICE_HOST="10.10.20.48", DEVICE_PORT="830"):
            s = NC.router_settings(host="127.0.0.1", port="8300")
            self.assertEqual((s["host"], s["port"]), ("127.0.0.1", 8300))


class ConnectTests(unittest.TestCase):
    def test_missing_settings_are_reported(self):
        with clean_env(DEVICE_HOST="10.10.20.48"):
            with self.assertRaises(NC.NetconfClientError) as ctx:
                NC.connect()
        self.assertIn("Missing NETCONF settings: password", str(ctx.exception))

    def test_connects_with_lab_options(self):
        with clean_env(), patch("netconf_client.manager.connect") as connect:
            NC.connect("10.10.20.48", 830, "developer", "pw")
        kwargs = connect.call_args.kwargs
        self.assertEqual(kwargs["port"], 830)
        self.assertEqual(kwargs["device_params"], {"name": "iosxe"})
        self.assertFalse(kwargs["hostkey_verify"])

    def test_bad_login_gives_clear_message(self):
        with clean_env(), patch("netconf_client.manager.connect", side_effect=AuthenticationError("denied")):
            with self.assertRaises(NC.NetconfClientError) as ctx:
                NC.connect("10.10.20.48", 830, "developer", "wrong")
        self.assertIn("rejected the login", str(ctx.exception))

    def test_ssh_failure_gives_clear_message(self):
        with clean_env(), patch("netconf_client.manager.connect", side_effect=SSHError("no session")):
            with self.assertRaises(NC.NetconfClientError) as ctx:
                NC.connect("10.10.20.48", 830, "developer", "pw")
        self.assertIn("NETCONF is enabled on port 830", str(ctx.exception))

    def test_unreachable_host_gives_clear_message(self):
        with clean_env(), patch("netconf_client.manager.connect", side_effect=TimeoutError("timed out")):
            with self.assertRaises(NC.NetconfClientError) as ctx:
                NC.connect("10.10.20.48", 830, "developer", "pw")
        self.assertIn("VPN", str(ctx.exception))


class CapabilityTests(unittest.TestCase):
    def test_all_required_models_present(self):
        self.assertEqual(NC.missing_models(CAPS), [])

    def test_missing_model_is_detected(self):
        self.assertEqual(NC.missing_models(CAPS[:2]), ["Cisco-IOS-XE-native"])

    def test_capabilities_are_sorted(self):
        self.assertEqual(NC.capabilities(fake_session(caps=list(reversed(CAPS)))), sorted(CAPS))


class SimulatorTests(unittest.TestCase):
    def test_simulator_is_detected(self):
        self.assertTrue(NC.is_simulator(fake_session(caps=CAPS + ["urn:g7:simulator"])))

    def test_real_router_is_not_simulator(self):
        self.assertFalse(NC.is_simulator(fake_session()))


class RunningConfigTests(unittest.TestCase):
    def test_requests_running_datastore_with_filter(self):
        session = fake_session()
        self.assertEqual(NC.get_running_config(session), REPLY)
        session.get_config.assert_called_once_with(source="running", filter=NC.RUNNING_CONFIG_FILTER)

    def test_rpc_failure_gives_clear_message(self):
        session = fake_session()
        session.get_config.side_effect = TimeoutExpiredError("no reply")
        with self.assertRaises(NC.NetconfClientError):
            NC.get_running_config(session)

    def test_reply_works_with_auditor_parser(self):
        cfg = auditor.parse_config(REPLY)
        self.assertEqual(cfg["hostname"], "CSR1000v")
        self.assertEqual(cfg["interfaces"]["Loopback100"]["ip"], "192.168.100.1")


class SnapshotTests(unittest.TestCase):
    def test_snapshot_is_saved_with_safe_name(self):
        with tempfile.TemporaryDirectory() as folder:
            path = NC.save_snapshot(REPLY, "10.10.20.48:830", folder)
            self.assertTrue(path.name.startswith("running-config_10.10.20.48-830_"))
            self.assertEqual(Path(path).read_text(encoding="utf-8"), REPLY)


class FetchTests(unittest.TestCase):
    def test_fetch_returns_config_and_capabilities(self):
        with clean_env(), patch("netconf_client.manager.connect", return_value=fake_session()):
            result = NC.fetch_running_config("10.10.20.48", 830, "developer", "pw")
        self.assertEqual(result["xml"], REPLY)
        self.assertEqual(result["missing_models"], [])
        self.assertIsNone(result["snapshot"])

    def test_fetch_stops_when_models_are_missing(self):
        with clean_env(), patch("netconf_client.manager.connect", return_value=fake_session(caps=CAPS[:1])):
            with self.assertRaises(NC.NetconfClientError) as ctx:
                NC.fetch_running_config("10.10.20.48", 830, "developer", "pw")
        self.assertIn("ietf-interfaces", str(ctx.exception))

    def test_fetch_can_save_snapshot(self):
        with tempfile.TemporaryDirectory() as folder, clean_env(), \
                patch("netconf_client.manager.connect", return_value=fake_session()):
            result = NC.fetch_running_config("10.10.20.48", 830, "developer", "pw", save=True, folder=folder)
            self.assertTrue(result["snapshot"].exists())


class CommandLineTests(unittest.TestCase):
    def test_success_returns_zero(self):
        with clean_env(DEVICE_PASS="pw"), patch("netconf_client.load_dotenv"), \
                patch("netconf_client.manager.connect", return_value=fake_session()), \
                patch("builtins.print"):
            self.assertEqual(NC.main(["--host", "10.10.20.48", "--user", "developer"]), 0)

    def test_failure_returns_two(self):
        with clean_env(DEVICE_PASS="pw"), patch("netconf_client.load_dotenv"), \
                patch("netconf_client.manager.connect", side_effect=AuthenticationError("denied")), \
                patch("builtins.print") as printed:
            self.assertEqual(NC.main(["--host", "10.10.20.48", "--user", "developer"]), 2)
        self.assertIn("rejected the login", printed.call_args.args[0])


if __name__ == "__main__":
    unittest.main()
