#!/usr/bin/env python3
"""Runs one audit from start to finish. Used by the web page and by Jenkins.

Command line:  python3 auditor.py            audit once and alert on Webex
               python3 auditor.py --no-alert  audit once, print only
Exit code: 0 = compliant, 1 = discrepancies found, 2 = the audit could not run.
"""
import argparse
import datetime
import json
import sys
from pathlib import Path

from dotenv import load_dotenv

import compliance
import config_parser
import netconf_client
import webex_notifier

load_dotenv()
SIMULATOR_CAPABILITY = "urn:g7:simulator"

REPORT_DIR = Path(__file__).resolve().parent / "reports"


def run_audit(alert=True):
    """Pull, compare, alert, save. Returns the finished report."""
    rules = compliance.load_model()
    baseline = compliance.load_baseline(rules)
    with netconf_client.connect() as session:
        xml_text = netconf_client.get_running_config(session, subtree_filter=None)
        simulator = SIMULATOR_CAPABILITY in netconf_client.capabilities(session)
    running = config_parser.parse_running_config(xml_text)

    settings = netconf_client.connection_settings()
    report = compliance.audit(rules, baseline, running)
    report.update({
        "id": _next_id(),
        "time": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "device": running["system"].get("hostname", "unknown"),
        "address": f"{settings['host']}:{settings['port']}",
        "simulator": simulator,
        "running": running,
        "xml": config_parser.redact(xml_text),
    })
    report["alert"] = (_alert(report) if alert
                       else {"status": "off", "detail": "Alerts were turned off for this audit."})
    _save(report)
    return report


def restore(path):
    """Push the approved value of one setting back to the router."""
    rules = compliance.load_model()
    baseline = compliance.load_baseline(rules)
    with netconf_client.connect() as session:
        running = config_parser.parse_running_config(
            netconf_client.get_running_config(session, subtree_filter=None))
        finding = next((f for f in compliance.audit(rules, baseline, running)["findings"]
                        if f["path"] == path), None)
        if finding is None:
            raise ValueError("This discrepancy no longer exists. Run a new audit.")
        if not finding["fixable"]:
            raise ValueError("This one needs an L2 engineer.")
        payload = config_parser.build_fix(path, baseline)
        return session.edit_config(target="running", config=payload).ok


def _alert(report):
    """Send the discrepancies to Webex. Says what happened, for the dashboard."""
    if report["compliant"]:
        return {"status": "not_needed", "detail": "No discrepancies, so no alert was sent."}

    def show(value):
        if value is None:
            return "not configured"
        return str(value).lower() if isinstance(value, bool) else value

    issues = [{"path": f["path"], "severity": f["severity"].capitalize(),
               "expected": show(f["expected"]), "actual": show(f["found"])}
              for f in report["findings"]]
    label = " (SIMULATOR TEST, not a real router)" if report["simulator"] else ""
    message = webex_notifier.build_alert(issues, f"{report['device']}{label}, audit #{report['id']}")
    sent, detail = webex_notifier.send_webex_alert(message)
    if sent:
        return {"status": "sent", "message": message,
                "detail": "Alert posted to the L1 support space."}
    status = "not_configured" if "missing" in detail else "failed"
    return {"status": status, "message": message, "detail": detail}


def _next_id():
    ids = [int(p.stem.split("-")[1]) for p in REPORT_DIR.glob("audit-*.json")]
    return max(ids, default=0) + 1


def _save(report):
    REPORT_DIR.mkdir(exist_ok=True)
    path = REPORT_DIR / f"audit-{report['id']:04d}.json"
    path.write_text(json.dumps(report, indent=2), encoding="utf-8")


def history(limit=20):
    """Newest audits first."""
    files = sorted(REPORT_DIR.glob("audit-*.json"), reverse=True)[:limit]
    return [json.loads(p.read_text(encoding="utf-8")) for p in files]


def main():
    parser = argparse.ArgumentParser(description="Automated Network Configuration Auditor")
    parser.add_argument("--no-alert", action="store_true", help="do not post to Webex")
    args = parser.parse_args()
    try:
        report = run_audit(alert=not args.no_alert)
    except Exception as err:  # any failure must give Jenkins a clear exit code
        print(f"AUDIT COULD NOT RUN: {type(err).__name__}: {err}")
        return 2
    label = " (SIMULATOR)" if report["simulator"] else ""
    print(f"Audit #{report['id']} of {report['device']} at {report['address']}{label}")
    print(f"{report['passed']} of {report['checks']} checks passed")
    for f in report["findings"]:
        print(f"  [{f['severity'].upper():6}] {f['path']}: {f['reason']} "
              f"(expected {f['expected']!r}, found {f['found']!r})")
    print(f"Webex: {report['alert']['detail']}")
    return 0 if report["compliant"] else 1


if __name__ == "__main__":
    sys.exit(main())