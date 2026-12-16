"""Core logic: pull running-config (NETCONF), compare to YANG-based baseline, alert via Webex."""

import json
import xml.etree.ElementTree as ET

from webex_notifier import build_alert, send_webex_alert


NETCONF_FILTER = """<filter type="subtree">
  <native xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-native"><hostname/></native>
  <interfaces xmlns="urn:ietf:params:xml:ns:yang:ietf-interfaces"/>
</filter>"""

SEVERITY = {
    "hostname": "Low",
    "enabled": "Medium",
    "ip": "High",
    "netmask": "High",
    "missing": "Critical"
}


def get_running_config(host, port, user, password):
    """Pull running-config over NETCONF (ncclient) and return raw XML."""

    from ncclient import manager

    with manager.connect(
        host=host,
        port=int(port),
        username=user,
        password=password,
        hostkey_verify=False,
        device_params={"name": "iosxe"},
        timeout=30
    ) as m:
        return m.get_config(
            source="running",
            filter=NETCONF_FILTER
        ).xml


def _ln(tag):
    return tag.split("}")[-1]


def parse_config(xml_str):
    """Flatten the NETCONF XML reply into structured configuration data."""

    root = ET.fromstring(xml_str)

    cfg = {
        "hostname": None,
        "interfaces": {}
    }

    for el in root.iter():

        if _ln(el.tag) == "hostname":
            cfg["hostname"] = (el.text or "").strip()

        if _ln(el.tag) == "interface" and any(
            _ln(c.tag) == "name" for c in el
        ):
            item = {}

            for n in el.iter():
                t, v = _ln(n.tag), (n.text or "").strip()

                if t == "name":
                    name = v
                elif t == "enabled":
                    item["enabled"] = v.lower() == "true"
                elif t == "ip":
                    item["ip"] = v
                elif t == "netmask":
                    item["netmask"] = v

            cfg["interfaces"][name] = item

    return cfg


def load_baseline(path="baseline.json"):
    """Load the approved network configuration baseline."""

    with open(path) as f:
        return json.load(f)


def compare(baseline, actual):
    """Return discrepancies between the baseline and actual configuration."""

    issues = []

    def add(path, exp, act, key):
        issues.append({
            "path": path,
            "expected": exp,
            "actual": act,
            "severity": SEVERITY[key]
        })

    if baseline.get("hostname") != actual.get("hostname"):
        add(
            "native/hostname",
            baseline.get("hostname"),
            actual.get("hostname"),
            "hostname"
        )

    for name, exp in baseline.get("interfaces", {}).items():

        act = actual.get("interfaces", {}).get(name)

        if act is None:
            add(
                f"interfaces/{name}",
                "present",
                "MISSING",
                "missing"
            )
            continue

        for k, v in exp.items():

            if act.get(k) != v:
                add(
                    f"interfaces/{name}/{k}",
                    v,
                    act.get(k),
                    k
                )

    return issues


def run_audit(
    host=None,
    port=830,
    user=None,
    password=None,
    baseline_path="baseline.json",
    demo=False,
    notify=True,
    token=None,
    room_id=None
):
    """Execute a network configuration audit and return its results."""

    # Step 1: Load the approved configuration baseline
    baseline = load_baseline(baseline_path)

    # Step 2: Retrieve the actual network configuration
    if demo:
        actual = DEMO_ACTUAL
        device = "CSR1000v-LAB (Demo)"
    else:
        if not host or not user or not password:
            raise ValueError(
                "Host, username, and password are required for a live audit."
            )

        raw_xml = get_running_config(
            host,
            port,
            user,
            password
        )

        actual = parse_config(raw_xml)
        device = host

    # Step 3: Compare actual configuration against the baseline
    issues = compare(baseline, actual)

    # Step 4: Prepare the audit results
    result = {
        "device": device,
        "mode": "demo" if demo else "live",
        "compliant": len(issues) == 0,
        "total_discrepancies": len(issues),
        "baseline": baseline,
        "actual": actual,
        "issues": issues,
        "alert_message": None,
        "notification": {
            "attempted": False,
            "success": None,
            "detail": "No discrepancies detected"
        }
    }

    # Step 5: Generate and send an alert if drift is detected
    if issues:
        message = build_alert(issues, device)
        result["alert_message"] = message

        if notify:
            success, detail = send_webex_alert(
                message,
                token=token,
                room_id=room_id
            )

            result["notification"] = {
                "attempted": True,
                "success": success,
                "detail": detail
            }
        else:
            result["notification"]["detail"] = (
                "Webex notification disabled"
            )

    # Step 6: Return the complete audit results
    return result

# Demo data so the UI works without a device
# Clearly labelled "Demo" in the UI

DEMO_ACTUAL = {
    "hostname": "CSR1000v-LAB",
    "interfaces": {
        "GigabitEthernet1": {
            "enabled": True,
            "ip": "10.10.20.48",
            "netmask": "255.255.255.0"
        },
        "Loopback100": {
            "enabled": False,
            "ip": "192.168.100.1",
            "netmask": "255.255.255.0"
        }
    }
}
