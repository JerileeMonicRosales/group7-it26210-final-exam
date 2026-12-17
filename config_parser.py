"""Reads the router's XML reply and builds the changes that restore approved values.

netconf_client.py talks to the router. This file only works on the XML.
"""
from xml.sax.saxutils import escape

from lxml import etree

IETF_INTERFACES = "urn:ietf:params:xml:ns:yang:ietf-interfaces"
XE_NATIVE = "http://cisco.com/ns/yang/Cisco-IOS-XE-native"
XE_HTTP = "http://cisco.com/ns/yang/Cisco-IOS-XE-http"
NETCONF_BASE = "urn:ietf:params:xml:ns:netconf:base:1.0"
SECRET_TAGS = {"password", "secret", "key-string", "community", "key"}


# ---------------------------------------------------------------------------
# Reading the XML
# ---------------------------------------------------------------------------
def _root(xml_text):
    if isinstance(xml_text, str):
        xml_text = xml_text.encode("utf-8")
    parser = etree.XMLParser(remove_blank_text=True, resolve_entities=False,
                             huge_tree=True)
    return etree.fromstring(xml_text, parser)


def _child(node, *path):
    """Follow a path of tag names, ignoring XML namespaces."""
    for tag in path:
        if node is None:
            return None
        node = next((c for c in node if isinstance(c.tag, str)
                     and etree.QName(c).localname == tag), None)
    return node


def _text(node, *path):
    found = _child(node, *path)
    if found is None or found.text is None:
        return None
    return found.text.strip() or None


def _boolean(value, default):
    return default if value is None else value.lower() == "true"


def parse_running_config(xml_text):
    """Turn the router's XML into the shape defined by g7-network-baseline."""
    root = _root(xml_text)
    native = root.find(f".//{{{XE_NATIVE}}}native")
    interfaces = root.find(f".//{{{IETF_INTERFACES}}}interfaces")
    if native is None or interfaces is None:
        raise ValueError("The reply has no Cisco-IOS-XE-native or "
                         "ietf-interfaces data. Is netconf-yang enabled?")

    config = {
        "system": {"hostname": _text(native, "hostname"),
                   "domain-name": _text(native, "ip", "domain", "name")},
        # IOS XE leaves these out of the reply when they are not configured.
        "services": {
            "http-server": _boolean(_text(native, "ip", "http", "server"), False),
            "https-server": _boolean(
                _text(native, "ip", "http", "secure-server"), False)},
        "interface": [],
    }
    for item in interfaces:
        if not isinstance(item.tag, str):
            continue
        entry = {
            "name": _text(item, "name"),
            "description": _text(item, "description"),
            "enabled": _boolean(_text(item, "enabled"), True),
            "ipv4-address": _text(item, "ipv4", "address", "ip"),
            "netmask": _text(item, "ipv4", "address", "netmask"),
        }
        config["interface"].append(
            {k: v for k, v in entry.items() if v is not None})
    config["system"] = {k: v for k, v in config["system"].items() if v is not None}
    return config


def redact(xml_text):
    """Indent the XML and hide passwords before it is shown or saved."""
    root = _root(xml_text)
    for node in root.iter():
        if (isinstance(node.tag, str) and len(node) == 0 and node.text
                and etree.QName(node).localname in SECRET_TAGS):
            node.text = "***hidden***"
    return etree.tostring(root, pretty_print=True, encoding="unicode")


# ---------------------------------------------------------------------------
# Restoring the approved value (extends the edit-config step of Activity 5)
# ---------------------------------------------------------------------------
def _interface_payload(name, body):
    return (f'<config xmlns="{NETCONF_BASE}"><interfaces xmlns="{IETF_INTERFACES}">'
            f"<interface><name>{escape(name)}</name>{body}</interface>"
            "</interfaces></config>")


def _native_payload(body):
    return (f'<config xmlns="{NETCONF_BASE}"><native xmlns="{XE_NATIVE}">'
            f"{body}</native></config>")


def build_fix(path, baseline):
    """Return the <edit-config> payload that restores one approved setting."""
    parts = path.split("/")
    if parts[0] == "system":
        value = escape(baseline["system"][parts[1]])
        if parts[1] == "hostname":
            return _native_payload(f"<hostname>{value}</hostname>")
        return _native_payload(f"<ip><domain><name>{value}</name></domain></ip>")
    if parts[0] == "services":
        tag = {"http-server": "server", "https-server": "secure-server"}[parts[1]]
        value = str(baseline["services"][parts[1]]).lower()
        return _native_payload(f'<ip><http xmlns="{XE_HTTP}">'
                               f"<{tag}>{value}</{tag}></http></ip>")

    # interface[<name>]/<leaf>, where <name> may itself contain a slash
    name, leaf = path[len("interface["):].rsplit("]/", 1)
    approved = next(i for i in baseline["interface"] if i["name"] == name)
    if leaf == "description":
        return _interface_payload(
            name, f"<description>{escape(approved[leaf])}</description>")
    if leaf == "enabled":
        return _interface_payload(
            name, f"<enabled>{str(approved[leaf]).lower()}</enabled>")
    raise ValueError(f"{leaf} must be corrected by an L2 engineer")