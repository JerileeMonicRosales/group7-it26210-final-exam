"""Tests for the Webex module. No real message is sent."""
from unittest.mock import patch, MagicMock

import requests

import webex_notifier as W

ISSUES = [
    {"path": "system/hostname", "severity": "High",
     "expected": "CSR1kv-L1", "actual": "Router"},
    {"path": "interface[Loopback100]/enabled", "severity": "High",
     "expected": "true", "actual": "false"},
]


# ============================================================
# C. WEBEX ALERT FORMATTING TESTS
# ============================================================

def test_alert_device_details():
    """TC12: Alert includes the device and discrepancy count."""

    message = W.build_alert(ISSUES, "CSR1000v-LAB")

    assert "CSR1000v-LAB" in message
    assert "Total discrepancies:** 2" in message


def test_alert_discrepancy_details():
    """TC13: Alert includes severity, expected and actual values."""

    message = W.build_alert(ISSUES, "CSR1000v-LAB")

    for issue in ISSUES:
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
