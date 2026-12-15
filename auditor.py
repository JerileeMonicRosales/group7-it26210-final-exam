"""Core logic: pull running-config (NETCONF), compare to YANG-based baseline, alert via Webex."""
import json, os
import xml.etree.ElementTree as ET
from datetime import datetime
import requests

NETCONF_FILTER = """<filter type="subtree">
  <native xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-native"><hostname/></native>
  <interfaces xmlns="urn:ietf:params:xml:ns:yang:ietf-interfaces"/>
</filter>"""
SEVERITY = {"hostname": "Low", "enabled": "Medium", "ip": "High", "netmask": "High", "missing": "Critical"}


def get_running_config(host, port, user, password):
    """Pull running-config over NETCONF (ncclient) and return raw XML."""
    from ncclient import manager
    with manager.connect(host=host, port=int(port), username=user, password=password,
                         hostkey_verify=False, device_params={"name": "iosxe"}, timeout=30) as m:
        return m.get_config(source="running", filter=NETCONF_FILTER).xml


def _ln(tag):
    return tag.split("}")[-1]


def parse_config(xml_str):
    """Flatten the NETCONF XML reply into {'hostname':..., 'interfaces': {name: {...}}}."""
    root = ET.fromstring(xml_str)
    cfg = {"hostname": None, "interfaces": {}}
    for el in root.iter():
        if _ln(el.tag) == "hostname":
            cfg["hostname"] = (el.text or "").strip()
        if _ln(el.tag) == "interface" and any(_ln(c.tag) == "name" for c in el):
            item = {}
            for n in el.iter():
                t, v = _ln(n.tag), (n.text or "").strip()
                if t == "name": name = v
                elif t == "enabled": item["enabled"] = v.lower() == "true"
                elif t == "ip": item["ip"] = v
                elif t == "netmask": item["netmask"] = v
            cfg["interfaces"][name] = item
    return cfg


def load_baseline(path="baseline.json"):
    with open(path) as f:
        return json.load(f)


def compare(baseline, actual):
    """Return list of discrepancies between YANG-based baseline and actual config."""
    issues = []
    def add(path, exp, act, key):
        issues.append({"path": path, "expected": exp, "actual": act, "severity": SEVERITY[key]})
    if baseline.get("hostname") != actual.get("hostname"):
        add("native/hostname", baseline.get("hostname"), actual.get("hostname"), "hostname")
    for name, exp in baseline.get("interfaces", {}).items():
        act = actual.get("interfaces", {}).get(name)
        if act is None:
            add(f"interfaces/{name}", "present", "MISSING", "missing"); continue
        for k, v in exp.items():
            if act.get(k) != v:
                add(f"interfaces/{name}/{k}", v, act.get(k), k)
    return issues


def build_alert(issues, device):
    lines = [f"- **{i['severity']}** `{i['path']}`: expected `{i['expected']}`, found `{i['actual']}`" for i in issues]
    return (f"## ⚠️ Config drift on {device}\n{len(issues)} discrepancy(ies) at "
            f"{datetime.now():%Y-%m-%d %H:%M:%S}\n" + "\n".join(lines))


def send_webex_alert(markdown, token=None, room_id=None):
    """Post alert to a Webex space. Token/room come from .env. Returns (ok, detail)."""
    token, room_id = token or os.getenv("WEBEX_TOKEN"), room_id or os.getenv("WEBEX_ROOM_ID")
    if not token or not room_id:
        return False, "WEBEX_TOKEN or WEBEX_ROOM_ID is missing in .env"
    r = requests.post("https://webexapis.com/v1/messages",
                      headers={"Authorization": f"Bearer {token}"},
                      json={"roomId": room_id, "markdown": markdown}, timeout=15)
    return r.status_code == 200, f"HTTP {r.status_code}"


# Demo data so the UI works without a device (clearly labelled "Demo" in the UI)
DEMO_ACTUAL = {"hostname": "CSR1000v-LAB", "interfaces": {
    "GigabitEthernet1": {"enabled": True, "ip": "10.10.20.48", "netmask": "255.255.255.0"},
    "Loopback100": {"enabled": False, "ip": "192.168.100.1", "netmask": "255.255.255.0"}}}
