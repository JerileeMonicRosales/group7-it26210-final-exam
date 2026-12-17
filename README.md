# Automated Network Configuration Auditor
Python tool that pulls a device's running-config via NETCONF, compares it with a YANG-based baseline (`baseline.json`), and alerts L1 engineers through the Webex Teams API when drift is found. Read-only: it never changes the device.

## Setup
```
python -m venv venv && source venv/bin/activate   # Windows: venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env    # fill in device + Webex values
streamlit run app.py   # Streamlit UI
python app_flask.py      # Flask UI (HTML/CSS), open http://127.0.0.1:5000
pytest -v
```
## Files
`auditor.py` core logic · `app.py` dashboard · `test_auditor.py` unit tests · `Jenkinsfile` CI (GitHub webhook -> pytest -> Webex) · `baseline.json` expected config
Add screenshots and your team's Scrum roles here before submitting.

## Interfaces (GUI and CLI)
- **GUI:** `python app_flask.py` (Flask + HTML/CSS) or `streamlit run app.py`
- **CLI:** `python cli.py --demo` or `python cli.py --host 10.10.20.48 --user developer` (add `--no-webex` or `--json`). Exits with code 1 when drift is found.

## NETCONF client (`netconf_client.py`)
Opens a NETCONF session over SSH (port 830), checks that the device advertises the YANG models the auditor needs (`ietf-interfaces`, `Cisco-IOS-XE-native`), and pulls the running-config with a `<get-config>` subtree filter. Read-only: it never sends `<edit-config>`.

Connection settings come from `.env` (`DEVICE_HOST`, `DEVICE_PORT`, `DEVICE_USER`, `DEVICE_PASS`; the `NC_*` names also work). Without them it uses the DEVASC lab router (`192.168.56.101:830`, user `cisco`). The password is never stored in code: set it in `.env` or the client asks for it.

Functions used by the dashboard and `compliance.py`: `router_settings()`, `connect()`, `get_running_config(session)`, `is_simulator(session)`.
```
python netconf_client.py                   # pull and print the running-config
python netconf_client.py --capabilities    # also list every capability the device advertises
python netconf_client.py --save            # also save it to reports/ (ignored by git)
python -m pytest test_netconf_client.py -v # unit tests, no device needed
```
Wrong credentials, an unreachable host, a timeout, or missing YANG support end with a clear message and exit code 2.
