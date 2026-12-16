"""Webex API integration for the Network Configuration Auditor."""

import os
from datetime import datetime

import requests


WEBEX_URL = "https://webexapis.com/v1/messages"
REQUEST_TIMEOUT = 15


def send_webex_alert(markdown, token=None, room_id=None):
    """Send a Markdown notification to a Webex space."""

    token = token or os.getenv("WEBEX_TOKEN")
    room_id = room_id or os.getenv("WEBEX_ROOM_ID")

    # Validate required credentials
    if not token or not room_id:
        return False, "WEBEX_TOKEN or WEBEX_ROOM_ID is missing"

    try:
        response = requests.post(
            WEBEX_URL,
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json"
            },
            json={
                "roomId": room_id,
                "markdown": markdown
            },
            timeout=REQUEST_TIMEOUT
        )

        # Check whether the request was successful
        if 200 <= response.status_code < 300:
            return True, f"HTTP {response.status_code}"

        return False, f"HTTP {response.status_code}"

    except requests.exceptions.Timeout:
        return False, "Webex API request timed out"

    except requests.exceptions.ConnectionError:
        return False, "Unable to connect to the Webex API"

    except requests.exceptions.RequestException:
        return False, "Webex API request failed"


def build_alert(issues, device):
    """Build a formatted configuration discrepancy alert."""

    lines = [
        "## Network Configuration Drift Detected",
        f"**Device:** {device}",
        f"**Timestamp:** {datetime.now():%Y-%m-%d %H:%M:%S}",
        f"**Total discrepancies:** {len(issues)}",
        "",
        "### Detected Discrepancies"
    ]

    # Include details of each detected discrepancy
    for index, issue in enumerate(issues, start=1):
        lines.extend([
            f"**{index}. {issue['path']}**",
            f"- Severity: {issue['severity']}",
            f"- Expected: `{issue['expected']}`",
            f"- Actual: `{issue['actual']}`",
            ""
        ])

    # Provide recommended corrective action
    lines.extend([
        "### Recommended Action",
        "Review the detected discrepancies against the approved "
        "configuration baseline. Obtain authorization before "
        "applying corrective changes."
    ])

    return "\n".join(lines)
