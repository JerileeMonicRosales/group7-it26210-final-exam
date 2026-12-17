"""Compliance module: read the YANG standard and compare a router against it.

Two checks are made for every setting:
  1. YANG rule   - does the value obey the model (mandatory, pattern, length)?
  2. Baseline    - is it the value that was approved for this router?
"""
import json
import re
from pathlib import Path

from pyang import context, repository

HERE = Path(__file__).resolve().parent
YANG_FILE = HERE / "yang" / "g7-network-baseline.yang"
BASELINE_FILE = HERE / "baseline.json"
ROOT_KEY = "g7-network-baseline:baseline"
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}
# Only these settings are safe for an L1 engineer to restore with one click.
L1_FIXABLE = {"hostname", "domain-name", "http-server", "https-server",
              "description", "enabled"}


# ---------------------------------------------------------------------------
# Reading the rules out of the YANG module
# ---------------------------------------------------------------------------
def load_model(path=YANG_FILE):
    """Parse the module with pyang and return {container: {leaf: rule}}."""
    ctx = context.Context(repository.FileRepository(str(Path(path).parent)))
    module = ctx.add_module(str(path), Path(path).read_text(encoding="utf-8"))
    ctx.validate()
    errors = [e for e in ctx.errors if e[1] not in ("UNUSED_IMPORT",)]
    if module is None or errors:
        raise ValueError(f"YANG module is not valid: {errors}")

    typedefs = {t.arg: t.search_one("type") for t in module.search("typedef")}
    baseline = module.search_one("container", "baseline")
    rules = {}
    for group in baseline.substmts:
        if group.keyword in ("container", "list"):
            rules[group.arg] = {leaf.arg: _leaf_rule(leaf, typedefs)
                                for leaf in group.search("leaf")}
    return rules


def _leaf_rule(leaf, typedefs):
    type_stmt = leaf.search_one("type")
    type_stmt = typedefs.get(type_stmt.arg.split(":")[-1], type_stmt)
    length = type_stmt.search_one("length")
    mandatory = leaf.search_one("mandatory")
    description = leaf.search_one("description")
    severity = next((s.arg for s in leaf.substmts
                     if isinstance(s.keyword, tuple) and s.keyword[1] == "severity"),
                    "medium")
    return {
        "type": type_stmt.arg,
        "patterns": [p.arg for p in type_stmt.search("pattern")],
        "length": tuple(int(n) for n in length.arg.split("..")) if length else None,
        "mandatory": mandatory is not None and mandatory.arg == "true",
        "severity": severity,
        "why": " ".join(description.arg.split()) if description else "",
    }


def check_value(rule, value):
    """Return why a value breaks its YANG rule, or None when it is valid."""
    if value is None:
        return "Required by the YANG model but not configured" if rule["mandatory"] else None
    if rule["type"] == "boolean":
        return None if isinstance(value, bool) else "Must be true or false"
    if not isinstance(value, str):
        return "Must be text"
    if any(not re.fullmatch(p, value) for p in rule["patterns"]):
        return "Does not match the pattern in the YANG model"
    if rule["length"] and not rule["length"][0] <= len(value) <= rule["length"][1]:
        return "Must be {} to {} characters long".format(*rule["length"])
    return None


# ---------------------------------------------------------------------------
# The approved baseline
# ---------------------------------------------------------------------------
def model_violations(rules, config):
    """Every place where a configuration breaks the YANG model."""
    return [(path, problem) for path, rule, value in _walk(rules, config)
            for problem in [check_value(rule, value)] if problem]


def _walk(rules, config):
    """Yield (path, rule, value) for every leaf the model defines."""
    for group in ("system", "services"):
        for leaf, rule in rules[group].items():
            yield f"{group}/{leaf}", rule, config.get(group, {}).get(leaf)
    for item in config.get("interface", []):
        for leaf, rule in rules["interface"].items():
            if leaf != "name":
                yield f"interface[{item['name']}]/{leaf}", rule, item.get(leaf)


def load_baseline(rules, path=BASELINE_FILE):
    """Load the approved values and refuse a baseline that breaks the model."""
    baseline = json.loads(Path(path).read_text(encoding="utf-8"))[ROOT_KEY]
    problems = model_violations(rules, baseline)
    if problems:
        raise ValueError("baseline.json breaks the YANG model: " + "; ".join(
            f"{path}: {problem}" for path, problem in problems))
    return baseline


# ---------------------------------------------------------------------------
# The audit
# ---------------------------------------------------------------------------
def audit(rules, baseline, running):
    """Compare a parsed running-config with the model and the baseline."""
    findings = []
    checks = 0
    live = {i["name"]: i for i in running["interface"]}
    approved = {i["name"]: i for i in baseline["interface"]}

    def add(path, kind, rule, expected, found, reason):
        leaf = path.rsplit("/", 1)[-1]
        findings.append({
            "path": path, "kind": kind, "severity": rule["severity"],
            "expected": expected, "found": found, "reason": reason,
            "why": rule["why"],
            "fixable": leaf in L1_FIXABLE and expected is not None,
        })

    def compare(path, rule, expected, found):
        nonlocal checks
        checks += 1
        problem = check_value(rule, found)
        if problem:
            add(path, "YANG rule", rule, expected, found, problem)
        elif expected != found:
            add(path, "Baseline", rule, expected, found,
                "Differs from the approved value")

    for group in ("system", "services"):
        for leaf, rule in rules[group].items():
            compare(f"{group}/{leaf}", rule, baseline[group].get(leaf),
                    running[group].get(leaf))

    presence = {"severity": "high",
                "why": "Interfaces may only be added or removed through a change request."}
    for name in sorted(set(approved) | set(live)):
        path = f"interface[{name}]"
        if name not in live or name not in approved:
            checks += 1
            missing = name not in live
            add(path, "Baseline", presence, "present" if missing else None,
                None if missing else "present",
                "Approved interface is missing" if missing
                else "Interface is not in the approved baseline")
            continue
        for leaf, rule in rules["interface"].items():
            if leaf != "name":
                compare(f"{path}/{leaf}", rule, approved[name].get(leaf),
                        live[name].get(leaf))

    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["path"]))
    return {"compliant": not findings, "checks": checks,
            "passed": checks - len(findings), "findings": findings}