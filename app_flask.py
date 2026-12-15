import os
from datetime import datetime
from dotenv import load_dotenv
from flask import Flask, render_template, request
import auditor as A

load_dotenv()
app = Flask(__name__)


@app.route("/", methods=["GET", "POST"])
def index():
    baseline = A.load_baseline()
    form = {"mode": "demo", "host": os.getenv("DEVICE_HOST", "10.10.20.48"), "port": os.getenv("DEVICE_PORT", "830"),
            "user": os.getenv("DEVICE_USER", "developer"), "send": True}
    last = error = None
    if request.method == "POST":
        f = request.form
        form.update(mode=f.get("mode", "demo"), host=f.get("host", ""), port=f.get("port", "830"),
                    user=f.get("user", ""), send="send" in f)
        try:
            if form["mode"] == "demo":
                actual = A.DEMO_ACTUAL
            else:
                actual = A.parse_config(A.get_running_config(form["host"], form["port"], form["user"], f.get("password", "")))
            issues = A.compare(baseline, actual)
            alert = A.build_alert(issues, form["host"]) if issues else None
            status = "No alert needed"
            if issues and form["send"]:
                ok, detail = A.send_webex_alert(alert)
                status = f"Webex alert sent ({detail})" if ok else f"Webex alert failed: {detail}"
            last = dict(actual=actual, issues=issues, alert=alert, status=status, time=datetime.now().strftime("%H:%M:%S"))
        except Exception as e:
            error = f"Audit failed: {e}. Check the host, port 830, and credentials, then run the audit again."
    return render_template("index.html", baseline=baseline, form=form, last=last, error=error,
                           checked=len(baseline["interfaces"]) + 1)


if __name__ == "__main__":
    app.run(debug=True)
