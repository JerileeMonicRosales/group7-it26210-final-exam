import json, os
from datetime import datetime
import pandas as pd
import streamlit as st
from dotenv import load_dotenv
import auditor as A

load_dotenv()
st.set_page_config(page_title="Config Auditor", page_icon="🛰️", layout="wide")
st.markdown("""<style>
@import url('https://fonts.googleapis.com/css2?family=Sora:wght@400;600;700&family=Inter:wght@400;500&display=swap');
html, body, [class*="css"] {font-family:'Inter',sans-serif;}
.stApp {background:#0e1b24; color:#e6eef2;}
h1,h2,h3 {font-family:'Sora',sans-serif !important; letter-spacing:-.02em;}
.hero {padding:28px 32px; border-radius:6px; background:linear-gradient(120deg,#12303d,#0e1b24 70%);
  border-left:6px solid #2dd4bf; margin-bottom:18px;}
.hero h1 {margin:0; font-size:2.1rem;} .hero p {margin:6px 0 0; color:#9fb6c1;}
.kpi {background:#142632; border-radius:6px; padding:16px 18px; border-bottom:3px solid var(--c);}
.kpi b {font-family:'Sora'; font-size:1.9rem; display:block;} .kpi span {color:#9fb6c1; font-size:.9rem;}
.ok{--c:#2dd4bf}.bad{--c:#f43f5e}.warn{--c:#f59e0b}.info{--c:#60a5fa}
</style>""", unsafe_allow_html=True)

st.markdown('<div class="hero"><h1>Network Configuration Auditor</h1>'
            '<p>Pulls the running-config over NETCONF, checks it against the YANG-based baseline, '
            'and alerts L1 engineers in Webex when something drifts.</p></div>', unsafe_allow_html=True)

with st.sidebar:
    st.header("Device")
    mode = st.radio("Source", ["Demo (no device)", "Live (NETCONF)"])
    host = st.text_input("Host", os.getenv("DEVICE_HOST", "10.10.20.48"))
    port = st.text_input("NETCONF port", os.getenv("DEVICE_PORT", "830"))
    user = st.text_input("Username", os.getenv("DEVICE_USER", "developer"))
    pwd = st.text_input("Password", os.getenv("DEVICE_PASS", ""), type="password")
    send = st.toggle("Send Webex alert on drift", value=True)
    run = st.button("Run audit", type="primary", use_container_width=True)

baseline = A.load_baseline()
if "history" not in st.session_state: st.session_state.history = []

if run:
    try:
        with st.spinner("Auditing device..."):
            actual = A.DEMO_ACTUAL if mode.startswith("Demo") else A.parse_config(A.get_running_config(host, port, user, pwd))
            issues = A.compare(baseline, actual)
        alert = A.build_alert(issues, host) if issues else None
        status = "No alert needed"
        if issues and send:
            ok, detail = A.send_webex_alert(alert)
            status = f"Webex alert sent ({detail})" if ok else f"Webex alert failed: {detail}"
        st.session_state.last = dict(actual=actual, issues=issues, alert=alert, status=status,
                                     time=datetime.now().strftime("%H:%M:%S"), mode=mode)
        st.session_state.history.append((st.session_state.last["time"], host, len(issues)))
    except Exception as e:
        st.error(f"Audit failed: {e}. Check the host, port 830, and credentials, then run the audit again.")

last = st.session_state.get("last")
if not last:
    st.info("Pick a source in the sidebar and select Run audit to start.")
    st.stop()

issues = last["issues"]
c = st.columns(4)
kpis = [("ok" if not issues else "bad", "Compliant" if not issues else "Drift found", "Result"),
        ("warn", len(issues), "Discrepancies"),
        ("info", sum(len(v) for v in [baseline["interfaces"]]) + 1, "Items checked"),
        ("info", last["time"], f"Last run ({last['mode'].split()[0]})")]
for col, (cls, big, small) in zip(c, kpis):
    col.markdown(f'<div class="kpi {cls}"><b>{big}</b><span>{small}</span></div>', unsafe_allow_html=True)

t1, t2, t3, t4 = st.tabs(["Discrepancies", "Expected vs actual", "Webex alert", "Architecture"])
with t1:
    if issues:
        df = pd.DataFrame(issues)
        st.dataframe(df.style.map(lambda v: {"Critical": "background:#f43f5e;color:#fff", "High": "background:#fb923c",
                     "Medium": "background:#f59e0b", "Low": "background:#60a5fa"}.get(v, ""), subset=["severity"]),
                     use_container_width=True, hide_index=True)
    else:
        st.success("The running-config matches the baseline.")
    st.caption(last["status"])
with t2:
    l, r = st.columns(2)
    l.subheader("Baseline (YANG model)"); l.json(baseline)
    r.subheader("Actual running-config"); r.json(last["actual"])
with t3:
    st.markdown(last["alert"] or "No alert was generated because there is no drift.")
with t4:
    st.graphviz_chart("""digraph{rankdir=LR; node[shape=box,style=filled,fillcolor="#142632",fontcolor=white,color="#2dd4bf"];
    edge[color="#9fb6c1"]; Dev[label="Developer\\n(git push)"]; GH[label="GitHub"]; J[label="Jenkins\\npytest"];
    UI[label="Streamlit UI"]; Py[label="auditor.py\\nncclient + compare"]; R[label="Network device\\n(NETCONF :830)"];
    Y[label="YANG baseline\\n(baseline.json)"]; W[label="Webex Teams API"]; L1[label="L1 engineers"];
    Dev->GH->J; J->W; UI->Py; Py->R[label="get-config"]; Y->Py; Py->W->L1;}""")
