const $ = id => document.getElementById(id);
let current = null, history = [], pending = null;

// All router data goes in as text, never as HTML.
function el(tag, props = {}, ...kids) {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...kids.filter(k => k !== null));
  return node;
}
// Older Firefox versions, like the one in the DEVASC VM, have no replaceChildren().
function fill(node, ...kids) {
  node.textContent = "";
  node.append(...kids);
}
const show = v => v === null || v === undefined ? "not configured" : String(v);
const sev = level => el("span", {className: "sev " + level, textContent: level[0].toUpperCase() + level.slice(1)});
const plural = n => n + (n === 1 ? " discrepancy" : " discrepancies");

async function api(url, body) {
  const options = body ? {method: "POST", body: JSON.stringify(body),
    headers: {"Content-Type": "application/json", "X-Auditor": "dashboard"}} : {};
  let reply, data;
  try { reply = await fetch(url, options); data = await reply.json(); }
  catch { throw new Error("The auditor is not running. Start app.py and try again."); }
  if (!reply.ok) throw new Error(data.error);
  return data;
}
function fail(err) { $("error").textContent = err.message; $("error").hidden = false; }

function table(heads, rows) {
  return el("div", {className: "scroll"}, el("table", {},
    el("thead", {}, el("tr", {}, ...heads.map(h => el("th", {textContent: h})))),
    el("tbody", {}, ...rows)));
}

function draw(report) {
  current = report;
  const bad = report.findings;
  $("sim").hidden = !report.simulator;
  $("title").textContent = report.compliant ? report.device + " follows the standard"
                                            : plural(bad.length) + " on " + report.device;
  $("sub").textContent = `Audit #${report.id}, ${report.time}. ${report.passed} of ${report.checks} checks passed.`;
  fill($("ticks"), ...bad.map(f => el("i", {className: f.severity})),
    ...Array.from({length: report.passed}, () => el("i")));
  fill($("p-find"), bad.length ? table(
    ["Severity", "Setting", "Approved", "On the router", "Action"],
    bad.map(f => el("tr", {}, el("td", {}, sev(f.severity)),
      el("td", {}, el("span", {className: "mono", textContent: f.path}),
        el("small", {textContent: f.reason + ". " + f.why})),
      el("td", {}, el("span", {className: "mono", textContent: show(f.expected)})),
      el("td", {}, el("span", {className: "mono", textContent: show(f.found)})),
      el("td", {}, f.fixable ? el("button", {textContent: "Restore", onclick: () => ask(f)})
                             : "Escalate to L2"))))
    : el("p", {className: "empty", textContent: "Nothing to fix. Every checked setting matches the approved baseline."}));

  const r = report.running;
  const rows = [...Object.entries(r.system), ...Object.entries(r.services)]
    .concat(r.interface.flatMap(i => Object.entries(i).filter(([k]) => k !== "name").map(([k, v]) => [i.name + " " + k, v])));
  fill($("p-conf"), el("div", {className: "two"},
    el("div", {}, el("h2", {textContent: "Running-config from NETCONF"}), el("pre", {textContent: report.xml, tabIndex: 0})),
    el("div", {}, el("h2", {textContent: "Settings the auditor checked"}),
      el("pre", {textContent: rows.map(([k, v]) => k + ": " + v).join("\n"), tabIndex: 0}))));

  const a = report.alert;
  const word = {sent: ["ok", "Sent"], not_needed: ["ok", "Not needed"], off: ["low", "Off"],
                not_configured: ["medium", "Not set up"], failed: ["high", "Failed"]}[a.status];
  fill($("p-alert"), el("p", {}, el("span", {className: "sev " + word[0], textContent: word[1]}), " " + a.detail),
    a.message ? el("pre", {className: "wrap", textContent: a.message, tabIndex: 0}) : "");
}

function drawHistory() {
  fill($("p-hist"), history.length ? table(["Audit", "Time", "Device", "Result", "Webex", ""],
    history.map(h => el("tr", {}, el("td", {textContent: "#" + h.id}), el("td", {textContent: h.time}),
      el("td", {textContent: h.device + (h.simulator ? " (simulator)" : "")}),
      el("td", {}, el("span", {className: "sev " + (h.compliant ? "ok" : "high"),
        textContent: h.compliant ? "Compliant" : plural(h.findings.length)})),
      el("td", {textContent: h.alert.status.replace("_", " ")}),
      el("td", {}, el("button", {textContent: "Open", onclick: () => { draw(h); tab("t-find"); }})))))
    : el("p", {className: "empty", textContent: "Finished audits are listed here."}));
}

function tab(id) {
  document.querySelectorAll("[role=tab]").forEach(t => {
    const on = t.id === id;
    t.setAttribute("aria-selected", on); t.tabIndex = on ? 0 : -1;
    $(t.getAttribute("aria-controls")).hidden = !on;
  });
}

async function run() {
  $("error").hidden = true; $("run").disabled = true; $("run").textContent = "Auditing...";
  try { const report = await api("/api/audit", {alert: $("alert").checked});
        history.unshift(report); draw(report); drawHistory(); }
  catch (err) { fail(err); }
  $("run").disabled = false; $("run").textContent = "Run audit";
}

function ask(finding) {
  pending = finding.path;
  $("confirm-text").textContent = `This changes ${finding.path} on the router from "${show(finding.found)}" to "${show(finding.expected)}", then runs a new audit.`;
  $("confirm").hidden = false;
  $("no").focus();
}
function closeConfirm() { $("confirm").hidden = true; }
$("no").onclick = closeConfirm;
$("confirm").onkeydown = e => {
  if (e.key === "Escape") closeConfirm();
  if (e.key === "Tab") {  // keep the keyboard inside the question
    e.preventDefault();
    (document.activeElement === $("no") ? $("yes") : $("no")).focus();
  }
};
$("yes").onclick = async () => {
  $("yes").disabled = true;
  try { await api("/api/restore", {path: pending}); closeConfirm(); tab("t-find"); await run(); }
  catch (err) { closeConfirm(); fail(err); }
  $("yes").disabled = false;
};
$("run").onclick = run;
const tabs = [...document.querySelectorAll("[role=tab]")];
tabs.forEach((t, i) => {
  t.onclick = () => tab(t.id);
  t.onkeydown = e => {
    const step = {ArrowRight: 1, ArrowLeft: -1}[e.key];
    if (step) { const next = tabs[(i + step + tabs.length) % tabs.length]; tab(next.id); next.focus(); }
  };
});
tab("t-find"); drawHistory();
$("p-find").append(el("p", {className: "empty", textContent: "Discrepancies appear here after an audit."}));
api("/api/status").then(s => {
  $("address").textContent = s.address; $("webex").textContent = s.webex ? "on" : "not set up";
  fill($("p-yang"), el("div", {className: "two"},
    el("div", {}, el("h2", {textContent: "YANG model: the rules"}), el("pre", {textContent: s.yang, tabIndex: 0})),
    el("div", {}, el("h2", {textContent: "Baseline: the approved values"}), el("pre", {textContent: JSON.stringify(s.baseline, null, 2), tabIndex: 0}))));
  history = s.history; drawHistory(); if (history.length) draw(history[0]);
}).catch(fail);