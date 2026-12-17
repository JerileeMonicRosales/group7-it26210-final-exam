import argparse
import getpass
import os
import re
import sys
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path

from dotenv import load_dotenv
from ncclient import manager
from ncclient.operations.errors import OperationError, TimeoutExpiredError
from ncclient.transport.errors import AuthenticationError, TransportError

DEFAULT_HOST = "192.168.56.101"
DEFAULT_PORT = 830
DEFAULT_USER = "cisco"
DEFAULT_TIMEOUT = 30
SIMULATOR_CAPABILITY = "urn:g7:simulator"
REQUIRED_MODELS = {
    "ietf-interfaces": "urn:ietf:params:xml:ns:yang:ietf-interfaces",
    "Cisco-IOS-XE-native": "http://cisco.com/ns/yang/Cisco-IOS-XE-native",
}
RUNNING_CONFIG_FILTER = """<filter type="subtree">
  <native xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-native"><hostname/></native>
  <interfaces xmlns="urn:ietf:params:xml:ns:yang:ietf-interfaces"/>
</filter>"""


class NetconfClientError(Exception):
    pass


def _env(*names):
    for name in names:
        value = os.getenv(name)
        if value:
            return value
    return None


def router_settings(host=None, port=None, user=None, password=None):
    return {
        "host": host or _env("DEVICE_HOST", "NC_HOST") or DEFAULT_HOST,
        "port": int(port or _env("DEVICE_PORT", "NC_PORT") or DEFAULT_PORT),
        "username": user or _env("DEVICE_USER", "NC_USER") or DEFAULT_USER,
        "password": password or _env("DEVICE_PASS", "NC_PASS"),
    }


def connect(host=None, port=None, user=None, password=None, timeout=DEFAULT_TIMEOUT):
    settings = router_settings(host, port, user, password)
    missing = [key for key in ("host", "username", "password") if not settings[key]]
    if missing:
        raise NetconfClientError(
            f"Missing NETCONF settings: {', '.join(missing)}. Set them in .env or pass them as options."
        )
    target = f"{settings['host']}:{settings['port']}"
    try:
        return manager.connect(
            **settings,
            hostkey_verify=False,
            allow_agent=False,
            look_for_keys=False,
            device_params={"name": "iosxe"},
            timeout=timeout,
        )
    except AuthenticationError:
        raise NetconfClientError(f"{target} rejected the login. Check the username and password.") from None
    except TransportError as e:
        raise NetconfClientError(
            f"Could not open a NETCONF session to {target} ({e}). Check the host address, your VPN connection, and that NETCONF is enabled on port {settings['port']}."
        ) from None
    except OSError as e:
        raise NetconfClientError(
            f"Could not reach {target} ({e}). Check the host address and your VPN connection."
        ) from None


def is_simulator(session):
    return any(SIMULATOR_CAPABILITY in cap for cap in session.server_capabilities)


def capabilities(session):
    return sorted(session.server_capabilities)


def missing_models(caps):
    return [name for name, namespace in REQUIRED_MODELS.items() if not any(namespace in cap for cap in caps)]


def get_running_config(session, subtree_filter=RUNNING_CONFIG_FILTER):
    try:
        return session.get_config(source="running", filter=subtree_filter).xml
    except (OperationError, TimeoutExpiredError) as e:
        raise NetconfClientError(f"The device refused the <get-config> request: {e}") from None


def save_snapshot(xml_text, host, folder="reports"):
    Path(folder).mkdir(parents=True, exist_ok=True)
    safe_host = re.sub(r"[^A-Za-z0-9.-]", "-", str(host))
    path = Path(folder) / f"running-config_{safe_host}_{datetime.now():%Y%m%d-%H%M%S}.xml"
    path.write_text(xml_text, encoding="utf-8")
    return path


def fetch_running_config(host=None, port=None, user=None, password=None,
                         check_models=True, save=False, folder="reports"):
    device = router_settings(host, port, user, password)["host"]
    with connect(host, port, user, password) as session:
        caps = capabilities(session)
        missing = missing_models(caps)
        if check_models and missing:
            raise NetconfClientError(
                f"{device} does not advertise the YANG models the auditor needs: {', '.join(missing)}."
            )
        xml_text = get_running_config(session)
    snapshot = save_snapshot(xml_text, device, folder) if save else None
    return {"host": device, "capabilities": caps, "missing_models": missing,
            "xml": xml_text, "snapshot": snapshot}


def pretty_xml(xml_text):
    root = ET.fromstring(xml_text)
    ET.indent(root)
    return ET.tostring(root, encoding="unicode")


def main(argv=None):
    load_dotenv()
    parser = argparse.ArgumentParser(description="Pull a device's running-config over NETCONF.")
    parser.add_argument("--host")
    parser.add_argument("--port")
    parser.add_argument("--user")
    parser.add_argument("--save", action="store_true", help="save the running-config to reports/")
    parser.add_argument("--capabilities", action="store_true", help="list every capability the device advertises")
    args = parser.parse_args(argv)

    password = router_settings()["password"] or getpass.getpass("Device password: ")
    try:
        result = fetch_running_config(args.host, args.port, args.user, password, save=args.save)
    except NetconfClientError as e:
        print(f"NETCONF error: {e}")
        return 2

    print(f"Connected to {result['host']}. The device advertises {len(result['capabilities'])} capabilities.")
    for name in REQUIRED_MODELS:
        print(f"  {name}: supported")
    if args.capabilities:
        print("\n".join(result["capabilities"]))
    print(pretty_xml(result["xml"]))
    if result["snapshot"]:
        print(f"Saved running-config to {result['snapshot']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
