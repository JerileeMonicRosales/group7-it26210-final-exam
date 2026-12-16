#!/usr/bin/env python3
"""Web dashboard for the Level 1 Support Engineers. Open http://localhost:5000"""
import json
import os

from flask import Flask, jsonify, render_template, request

import auditor
import compliance
import netconf_client

app = Flask(__name__)


@app.before_request
def same_page_only():
    """Other websites cannot set this header, so they cannot trigger a change."""
    if request.method == "POST" and request.headers.get("X-Auditor") != "dashboard":
        return jsonify(error="Use the dashboard to do this."), 403


def _explain(err):
    """Turn a technical failure into something an L1 engineer can act on."""
    name = type(err).__name__
    address = "{host}:{port}".format(**netconf_client.router_settings())
    if name == "AuthenticationError":
        return f"The router at {address} rejected the username or password."
    if name in ("SSHError", "SSHUnknownHostError", "SessionCloseError",
                "TimeoutError", "ConnectionRefusedError", "TimeoutExpiredError", "timeout"):
        return (f"No NETCONF answer from {address}. Check that the CSR1000v is "
                "running and that netconf-yang is enabled.")
    return f"{name}: {err}"


@app.get("/")
def index():
    return render_template("index.html")


@app.get("/api/status")
def status():
    settings = netconf_client.router_settings()
    return jsonify(address=f"{settings['host']}:{settings['port']}",
                   webex=bool(os.getenv("WEBEX_TOKEN") and os.getenv("WEBEX_ROOM_ID")),
                   yang=compliance.YANG_FILE.read_text(encoding="utf-8"),
                   baseline=json.loads(compliance.BASELINE_FILE.read_text(encoding="utf-8")),
                   history=auditor.history())


@app.post("/api/audit")
def audit():
    try:
        return jsonify(auditor.run_audit(alert=(request.get_json() or {}).get("alert", True)))
    except Exception as err:  # shown to the engineer instead of a stack trace
        return jsonify(error=_explain(err)), 502


@app.post("/api/restore")
def restore():
    path = (request.get_json() or {}).get("path", "")
    try:
        return jsonify(ok=auditor.restore(path))
    except ValueError as err:
        return jsonify(error=str(err)), 400
    except Exception as err:
        return jsonify(error=_explain(err)), 502


if __name__ == "__main__":
    # 127.0.0.1 only: the dashboard can change a router, so it stays on this PC.
    app.run(host="127.0.0.1", port=int(os.getenv("APP_PORT", "5000")))