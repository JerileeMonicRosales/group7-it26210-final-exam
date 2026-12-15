"""CLI for the Network Configuration Auditor. Same core logic as the web UI (auditor.py)."""
import argparse, getpass, json, os, sys
from dotenv import load_dotenv
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
import auditor as A

COLORS = {"Critical": "bold red", "High": "orange3", "Medium": "yellow", "Low": "cyan"}


def main(argv=None):
    load_dotenv()
    p = argparse.ArgumentParser(description="Audit a device's running-config against the YANG-based baseline.")
    p.add_argument("--demo", action="store_true", help="use built-in sample config (no device needed)")
    p.add_argument("--host", default=os.getenv("DEVICE_HOST", "10.10.20.48"))
    p.add_argument("--port", default=os.getenv("DEVICE_PORT", "830"))
    p.add_argument("--user", default=os.getenv("DEVICE_USER", "developer"))
    p.add_argument("--password", default=os.getenv("DEVICE_PASS"))
    p.add_argument("--baseline", default="baseline.json")
    p.add_argument("--no-webex", action="store_true", help="do not send a Webex alert")
    p.add_argument("--json", action="store_true", help="print the discrepancies as JSON")
    a = p.parse_args(argv)
    con = Console()

    try:
        if a.demo:
            actual = A.DEMO_ACTUAL
        else:
            pwd = a.password or getpass.getpass("Device password: ")
            con.print(f"Connecting to {a.host}:{a.port} over NETCONF...")
            actual = A.parse_config(A.get_running_config(a.host, a.port, a.user, pwd))
        issues = A.compare(A.load_baseline(a.baseline), actual)
    except Exception as e:
        con.print(f"[red]Audit failed:[/red] {e}. Check the host, port 830, and credentials, then run again.")
        return 2

    if a.json:
        print(json.dumps(issues, indent=2))
    elif not issues:
        con.print(Panel("The running-config matches the baseline.", title="Compliant", border_style="green"))
    else:
        t = Table(title=f"Drift found: {len(issues)} discrepancy(ies)", header_style="bold")
        for col in ("Path", "Expected", "Actual", "Severity"):
            t.add_column(col)
        for i in issues:
            t.add_row(i["path"], str(i["expected"]), str(i["actual"]), f"[{COLORS[i['severity']]}]{i['severity']}[/]")
        con.print(t)

    if issues and not a.no_webex:
        ok, detail = A.send_webex_alert(A.build_alert(issues, a.host))
        con.print(f"[green]Webex alert sent ({detail})[/green]" if ok else f"[red]Webex alert failed: {detail}[/red]")
    return 1 if issues else 0   # non-zero exit on drift, so CI can fail the build


if __name__ == "__main__":
    sys.exit(main())
