from pathlib import Path
from unittest.mock import patch, MagicMock
import xml.etree.ElementTree as ET

import pytest
import requests

import auditor as A
import webex_notifier as W


# ============================================================
# TEST FIXTURES
# ============================================================

TEST_DIR = Path(__file__).resolve().parent

COMPLIANT_XML = (
    TEST_DIR / "sample_compliant.xml"
).read_text(encoding="utf-8")

DRIFTED_XML = (
    TEST_DIR / "sample_drifted.xml"
).read_text(encoding="utf-8")


BASE = {
    "hostname": "R1",
    "interfaces": {
        "Lo1": {
            "enabled": True,
            "ip": "1.1.1.1",
            "netmask": "255.255.255.0"
        },
        "Lo2": {
            "enabled": True,
            "ip": "2.2.2.2",
            "netmask": "255.255.255.0"
        }
    }
}


# ============================================================
# A. XML PARSING TESTS
# ============================================================

def test_parse():
    """TC01: Parse a complete compliant NETCONF response."""

    assert A.parse_config(COMPLIANT_XML) == BASE


def test_parse_hostname():
    """TC02: Extract the hostname correctly."""

    actual = A.parse_config(COMPLIANT_XML)

    assert actual["hostname"] == "R1"


def test_parse_interfaces():
    """TC03: Extract all interface names and configurations."""

    actual = A.parse_config(COMPLIANT_XML)

    assert set(actual["interfaces"]) == {"Lo1", "Lo2"}

    assert actual["interfaces"]["Lo1"]["enabled"] is True
    assert actual["interfaces"]["Lo1"]["ip"] == "1.1.1.1"
    assert actual["interfaces"]["Lo2"]["ip"] == "2.2.2.2"


def test_parse_invalid_xml():
    """TC04: Detect malformed XML."""

    with pytest.raises(ET.ParseError):
        A.parse_config("<data><invalid></data>")


# ============================================================
# B. CONFIGURATION COMPARISON TESTS
# ============================================================

def test_no_drift():
    """TC05: Compliant configuration produces no discrepancies."""

    actual = A.parse_config(COMPLIANT_XML)

    assert A.compare(BASE, actual) == []


def test_hostname_drift():
    """TC06: Incorrect hostname is classified as Low."""

    actual = A.parse_config(COMPLIANT_XML)
    actual["hostname"] = "UNAUTHORIZED"

    issues = A.compare(BASE, actual)

    assert len(issues) == 1
    assert issues[0]["path"] == "native/hostname"
    assert issues[0]["severity"] == "Low"


def test_enabled_drift():
    """TC07: Incorrect interface status is classified as Medium."""

    actual = A.parse_config(COMPLIANT_XML)
    actual["interfaces"]["Lo1"]["enabled"] = False

    issues = A.compare(BASE, actual)

    assert len(issues) == 1
    assert issues[0]["severity"] == "Medium"
    assert issues[0]["expected"] is True
    assert issues[0]["actual"] is False


def test_drift_detected():
    """TC08: Incorrect IP address is classified as High."""

    actual = A.parse_config(COMPLIANT_XML)
    actual["interfaces"]["Lo1"]["ip"] = "9.9.9.9"

    issues = A.compare(BASE, actual)

    assert len(issues) == 1
    assert issues[0]["severity"] == "High"
    assert issues[0]["expected"] == "1.1.1.1"
    assert issues[0]["actual"] == "9.9.9.9"


def test_netmask_drift():
    """TC09: Incorrect subnet mask is classified as High."""

    actual = A.parse_config(COMPLIANT_XML)
    actual["interfaces"]["Lo1"]["netmask"] = "255.255.0.0"

    issues = A.compare(BASE, actual)

    assert len(issues) == 1
    assert issues[0]["severity"] == "High"


def test_missing_interface_is_critical():
    """TC10: Missing interface is classified as Critical."""

    actual = A.parse_config(COMPLIANT_XML)
    del actual["interfaces"]["Lo2"]

    issues = A.compare(BASE, actual)

    assert len(issues) == 1
    assert issues[0]["path"] == "interfaces/Lo2"
    assert issues[0]["severity"] == "Critical"


def test_multiple_discrepancies():
    """TC11: Detect all five intentional discrepancies."""

    actual = A.parse_config(DRIFTED_XML)

    issues = A.compare(BASE, actual)

    assert len(issues) == 5

    severities = [issue["severity"] for issue in issues]

    assert severities.count("Low") == 1
    assert severities.count("Medium") == 1
    assert severities.count("High") == 2
    assert severities.count("Critical") == 1


# ============================================================
# C. WEBEX ALERT FORMATTING TESTS
# ============================================================

def test_alert_device_details():
    """TC12: Alert includes the device and discrepancy count."""

    issues = A.compare(BASE, A.parse_config(DRIFTED_XML))

    message = W.build_alert(issues, "CSR1000v-LAB")

    assert "CSR1000v-LAB" in message
    assert "Total discrepancies:** 5" in message


def test_alert_discrepancy_details():
    """TC13: Alert includes severity, expected and actual values."""

    issues = A.compare(BASE, A.parse_config(DRIFTED_XML))

    message = W.build_alert(issues, "CSR1000v-LAB")

    for issue in issues:
        assert issue["path"] in message
        assert issue["severity"] in message
        assert str(issue["expected"]) in message
        assert str(issue["actual"]) in message


def test_alert_recommended_action():
    """TC14: Alert includes recommended corrective action."""

    message = W.build_alert([], "CSR1000v-LAB")

    assert "Recommended Action" in message
    assert "authorization" in message


# ============================================================
# D. WEBEX API INTEGRATION TESTS
# ============================================================

def test_webex_requires_credentials(monkeypatch):
    """TC15: Missing credentials prevent an API request."""

    monkeypatch.delenv("WEBEX_TOKEN", raising=False)
    monkeypatch.delenv("WEBEX_ROOM_ID", raising=False)

    with patch("webex_notifier.requests.post") as mock_post:

        success, detail = W.send_webex_alert("Test alert")

        assert success is False
        assert "missing" in detail
        mock_post.assert_not_called()


def test_webex_post():
    """TC16: Successful API request contains correct details."""

    with patch(
        "webex_notifier.requests.post",
        return_value=MagicMock(status_code=200)
    ) as mock_post:

        success, detail = W.send_webex_alert(
            "Test alert", "test-token", "test-room"
        )

        assert success is True
        assert detail == "HTTP 200"

        mock_post.assert_called_once_with(
            W.WEBEX_URL,
            headers={
                "Authorization": "Bearer test-token",
                "Content-Type": "application/json"
            },
            json={
                "roomId": "test-room",
                "markdown": "Test alert"
            },
            timeout=15
        )


def test_webex_environment_credentials(monkeypatch):
    """TC17: Credentials are retrieved from environment variables."""

    monkeypatch.setenv("WEBEX_TOKEN", "env-token")
    monkeypatch.setenv("WEBEX_ROOM_ID", "env-room")

    with patch(
        "webex_notifier.requests.post",
        return_value=MagicMock(status_code=200)
    ) as mock_post:

        success, _ = W.send_webex_alert("Test alert")

        assert success is True

        assert (
            mock_post.call_args.kwargs["headers"]["Authorization"]
            == "Bearer env-token"
        )

        assert (
            mock_post.call_args.kwargs["json"]["roomId"]
            == "env-room"
        )


def test_webex_unauthorized():
    """TC18: Unauthorized API response is handled."""

    with patch(
        "webex_notifier.requests.post",
        return_value=MagicMock(status_code=401)
    ):

        success, detail = W.send_webex_alert(
            "Test alert", "invalid-token", "test-room"
        )

        assert success is False
        assert detail == "HTTP 401"


def test_webex_server_error():
    """TC19: Webex server failure is handled."""

    with patch(
        "webex_notifier.requests.post",
        return_value=MagicMock(status_code=500)
    ):

        success, detail = W.send_webex_alert(
            "Test alert", "test-token", "test-room"
        )

        assert success is False
        assert detail == "HTTP 500"


def test_webex_timeout():
    """TC20: API timeout does not crash the application."""

    with patch(
        "webex_notifier.requests.post",
        side_effect=requests.exceptions.Timeout
    ):

        success, detail = W.send_webex_alert(
            "Test alert", "test-token", "test-room"
        )

        assert success is False
        assert "timed out" in detail


def test_webex_connection_error():
    """TC21: Network connection failure is handled."""

    with patch(
        "webex_notifier.requests.post",
        side_effect=requests.exceptions.ConnectionError
    ):

        success, detail = W.send_webex_alert(
            "Test alert", "test-token", "test-room"
        )

        assert success is False
        assert "Unable to connect" in detail


def test_webex_request_exception():
    """TC22: Unexpected API request errors are handled."""

    with patch(
        "webex_notifier.requests.post",
        side_effect=requests.exceptions.RequestException
    ):

        success, detail = W.send_webex_alert(
            "Test alert", "test-token", "test-room"
        )

        assert success is False
        assert "request failed" in detail


# ============================================================
# E. COMPONENT INTEGRATION TEST
# ============================================================

def test_audit_and_notification_integration():
    """TC23: Parse, compare, format and send a mocked alert."""

    actual = A.parse_config(DRIFTED_XML)
    issues = A.compare(BASE, actual)

    assert len(issues) == 5

    message = A.build_alert(issues, "CSR1000v-LAB")

    with patch(
        "webex_notifier.requests.post",
        return_value=MagicMock(status_code=200)
    ) as mock_post:

        success, detail = A.send_webex_alert(
            message, "test-token", "test-room"
        )

        assert success is True
        assert detail == "HTTP 200"
        mock_post.assert_called_once()

        assert (
            mock_post.call_args.kwargs["json"]["markdown"]
            == message
        )




# ============================================================
# F. CENTRALIZED AUDIT RUNNER TESTS
# ============================================================

def test_run_audit_compliant():
    """TC24: Compliant configuration does not trigger an alert."""

    with patch.object(A, "load_baseline", return_value=BASE), \
         patch.object(A, "get_running_config",
                      return_value=COMPLIANT_XML), \
         patch.object(A, "send_webex_alert") as mock_send:

        result = A.run_audit(
            host="test-router",
            user="test-user",
            password="test-password"
        )

        assert result["compliant"] is True
        assert result["total_discrepancies"] == 0
        assert result["issues"] == []
        assert result["alert_message"] is None
        assert result["notification"]["attempted"] is False

        mock_send.assert_not_called()


def test_run_audit_drift_notification():
    """TC25: Configuration drift triggers a Webex alert."""

    with patch.object(A, "load_baseline", return_value=BASE), \
         patch.object(A, "get_running_config",
                      return_value=DRIFTED_XML), \
         patch.object(A, "send_webex_alert",
                      return_value=(True, "HTTP 200")) as mock_send:

        result = A.run_audit(
            host="test-router",
            user="test-user",
            password="test-password"
        )

        assert result["compliant"] is False
        assert result["total_discrepancies"] == 5
        assert result["alert_message"] is not None
        assert result["notification"]["attempted"] is True
        assert result["notification"]["success"] is True

        mock_send.assert_called_once()


def test_run_audit_notification_disabled():
    """TC26: Audit detects drift without sending a notification."""

    with patch.object(A, "load_baseline", return_value=BASE), \
         patch.object(A, "get_running_config",
                      return_value=DRIFTED_XML), \
         patch.object(A, "send_webex_alert") as mock_send:

        result = A.run_audit(
            host="test-router",
            user="test-user",
            password="test-password",
            notify=False
        )

        assert result["total_discrepancies"] == 5
        assert result["notification"]["attempted"] is False
        assert result["notification"]["detail"] == (
            "Webex notification disabled"
        )

        mock_send.assert_not_called()


def test_run_audit_notification_failure():
    """TC27: Audit results remain available if Webex fails."""

    with patch.object(A, "load_baseline", return_value=BASE), \
         patch.object(A, "get_running_config",
                      return_value=DRIFTED_XML), \
         patch.object(A, "send_webex_alert",
                      return_value=(False, "HTTP 500")):

        result = A.run_audit(
            host="test-router",
            user="test-user",
            password="test-password"
        )

        assert result["compliant"] is False
        assert result["total_discrepancies"] == 5
        assert result["notification"]["attempted"] is True
        assert result["notification"]["success"] is False
        assert result["notification"]["detail"] == "HTTP 500"


def test_run_audit_demo_mode():
    """TC28: Demo audit runs without connecting to a router."""

    with patch.object(A, "load_baseline", return_value=BASE), \
         patch.object(A, "get_running_config") as mock_netconf, \
         patch.object(A, "send_webex_alert") as mock_send:

        result = A.run_audit(
            demo=True,
            notify=False
        )

        assert result["mode"] == "demo"
        assert result["actual"] == A.DEMO_ACTUAL
        assert result["notification"]["attempted"] is False

        mock_netconf.assert_not_called()
        mock_send.assert_not_called()
