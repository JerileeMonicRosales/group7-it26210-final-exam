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
