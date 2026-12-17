# Automated Network Configuration Auditor

Pulls the running-config of a Cisco IOS XE router over NETCONF, compares it with a
YANG data model and an approved baseline, and alerts Level 1 Support Engineers on
Webex when something does not match. Engineers work from a web dashboard.

IT26210 (DEVASC) final project, Group 7: Jerilee Monic Rosales, Gabrielle Teresse
Comillas, Mickaela Lasala, Hazel Ann Sy.

## How it works

1. `netconf_client.py` sends `<get-config>` to the router on port 830 (SSH), and
   `config_parser.py` turns the XML reply into structured data.
2. `compliance.py` reads the rules from `yang/g7-network-baseline.yang` with pyang and
   the approved values from `baseline.json`, then compares the router with both.
3. `webex_notifier.py` posts the discrepancies to the L1 support space.
4. `app.py` and the web page show the result. L1 can restore safe settings
   with `<edit-config>`; anything else is marked "Escalate to L2".

| File | Purpose |
| --- | --- |
| `app.py` | Web server for the dashboard |
| `templates/index.html` | Page structure |
| `static/style.css` | Page design |
| `static/playfair-display.woff2` | Heading font (SIL Open Font License) |
| `static/script.js` | Page behavior: runs audits, draws results, restores values |
| `auditor.py` | Runs one audit; also the command line used by Jenkins |
| `netconf_client.py` | Connects to the router and pulls the running-config |
| `config_parser.py` | Reads the XML, hides passwords, builds restore changes |
| `compliance.py` | YANG rules and comparison |
| `webex_notifier.py` | Webex alert |
| `yang/g7-network-baseline.yang` | The standard: rules and severities |
| `baseline.json` | The approved values for this router |
| `router_simulator.py` | NETCONF server for tests and rehearsal only |
| `tests/` | 54 unit and integration tests |
| `Jenkinsfile` | Install, validate YANG, test, smoke audit |

## Install

Needs Python 3.8 or newer (the DEVASC VM is fine).

```bash
git clone https://github.com/JerileeMonicRosales/group7-it26210-final-exam.git
cd group7-it26210-final-exam
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env        # then fill in the router and Webex values
```

On the router: `configure terminal`, then `netconf-yang`.

## Run

```bash
python3 app.py              # open http://localhost:5000
python3 auditor.py          # or audit once from the terminal
python3 netconf_client.py   # or only print the running-config
```

`auditor.py` exits with 0 (compliant), 1 (discrepancies found) or 2 (could not run).

### Without a router

```bash
python3 router_simulator.py                          # terminal 1
DEVICE_HOST=127.0.0.1 DEVICE_PORT=8300 python3 app.py  # terminal 2
```

The dashboard shows a yellow banner for every simulator audit.

## Test

```bash
python3 -m pytest -v
```

## Security

- Tokens and passwords come from environment variables. `.env` is never committed.
- Passwords are hidden before the running-config is displayed or saved.
- The dashboard listens on 127.0.0.1 only and has no login, so it is for lab use.
- SSH host keys are not verified, because lab routers are rebuilt often.

- Live demo run: December 17, 2026
