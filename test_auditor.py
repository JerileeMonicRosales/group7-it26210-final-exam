from unittest.mock import patch, MagicMock
import auditor as A

XML = """<data><native xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-native"><hostname>R1</hostname></native>
<interfaces xmlns="urn:ietf:params:xml:ns:yang:ietf-interfaces"><interface><name>Lo1</name><enabled>true</enabled>
<ipv4 xmlns="urn:ietf:params:xml:ns:yang:ietf-ip"><address><ip>1.1.1.1</ip><netmask>255.255.255.0</netmask></address></ipv4>
</interface></interfaces></data>"""
BASE = {"hostname": "R1", "interfaces": {"Lo1": {"enabled": True, "ip": "1.1.1.1", "netmask": "255.255.255.0"}}}

def test_parse():
    assert A.parse_config(XML) == {"hostname": "R1", "interfaces": {"Lo1": {"enabled": True, "ip": "1.1.1.1", "netmask": "255.255.255.0"}}}

def test_no_drift():
    assert A.compare(BASE, A.parse_config(XML)) == []

def test_drift_detected():
    act = A.parse_config(XML); act["interfaces"]["Lo1"]["ip"] = "9.9.9.9"
    i = A.compare(BASE, act)
    assert len(i) == 1 and i[0]["severity"] == "High"

def test_missing_interface_is_critical():
    act = {"hostname": "R1", "interfaces": {}}
    assert A.compare(BASE, act)[0]["severity"] == "Critical"

def test_webex_requires_credentials(monkeypatch):
    monkeypatch.delenv("WEBEX_TOKEN", raising=False)
    assert A.send_webex_alert("x")[0] is False

def test_webex_post():
    with patch("auditor.requests.post", return_value=MagicMock(status_code=200)) as p:
        assert A.send_webex_alert("hi", "tok", "room")[0] is True
        assert p.call_args.kwargs["json"]["roomId"] == "room"
