#!/usr/bin/env python3
"""Fail the build when a permission set definition is over-permissive.

Usage: python tools/policy_check.py config/desired_state.json [--rules config/policy_rules.json] [--json]
Exit code 0 when clean, 1 when any finding has severity FAIL, 2 on a bad input file.
"""
import argparse, fnmatch, json, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_RULES = os.path.join(HERE, "..", "config", "policy_rules.json")

def as_list(x):
    return x if isinstance(x, list) else ([] if x is None else [x])

def parse_duration_hours(d):
    m = re.fullmatch(r"PT(?:(\d+)H)?(?:(\d+)M)?", d or "")
    if not m or not (m.group(1) or m.group(2)):
        return None
    return int(m.group(1) or 0) + int(m.group(2) or 0) / 60.0

def finding(rule, ps, msg, sev="FAIL"):
    return {"rule": rule, "set": ps.get("name", "?"), "severity": sev, "message": msg}

def allow_statements(policy):
    if not policy:
        return []
    return [s for s in as_list(policy.get("Statement")) if s.get("Effect") == "Allow"]

def deny_actions(policy):
    out = []
    for s in as_list((policy or {}).get("Statement")):
        if s.get("Effect") == "Deny":
            out += [a.lower() for a in as_list(s.get("Action"))]
    return out

def is_read_like(action, prefixes):
    if action == "*":
        return False
    name = action.split(":", 1)[-1]
    return any(name.startswith(p) for p in prefixes)

def covers(denied, required):
    return any(fnmatch.fnmatch(required.lower(), d.lower()) for d in denied)

def check_set(ps, rules):
    f = []
    typ = ps.get("type")
    if typ not in ("read_only", "responder", "break_glass"):
        return [finding("PC000", ps, f"type must be read_only, responder or break_glass, got {typ!r}")]
    allow = rules["managed_policy_allowlist"][typ]
    for arn in ps.get("managed_policies") or []:
        if arn not in allow:
            f.append(finding("PC001", ps, f"managed policy {arn} is not on the allowlist for a {typ} set"))
    hours = parse_duration_hours(ps.get("session_duration"))
    limit = parse_duration_hours(rules["max_session"][typ])
    if hours is None:
        f.append(finding("PC005", ps, "session_duration is missing or not an ISO 8601 duration such as PT4H"))
    elif hours > limit:
        f.append(finding("PC005", ps, f"session duration {ps['session_duration']} exceeds the limit {rules['max_session'][typ]} for a {typ} set"))
    inline = ps.get("inline_policy")
    for st in allow_statements(inline):
        sid = st.get("Sid", "(no Sid)")
        if "NotAction" in st:
            f.append(finding("PC004", ps, f"statement {sid} allows with NotAction, which grants everything except the list"))
        actions = as_list(st.get("Action"))
        resources = as_list(st.get("Resource"))
        has_cond = bool(st.get("Condition"))
        for a in actions:
            if a in ("*", "*:*"):
                f.append(finding("PC002", ps, f"statement {sid} allows Action {a!r}"))
            elif typ != "break_glass" and a.endswith(":*") and a.split(":")[0].lower() in rules["high_risk_services"]:
                f.append(finding("PC003", ps, f"statement {sid} allows the whole service {a}"))
            if typ == "read_only" and not is_read_like(a, rules["read_prefixes"]):
                f.append(finding("PC006", ps, f"statement {sid} allows {a}, which is not a read action, in a read-only set"))
            if typ == "responder":
                hit = next((b for b in rules["forbidden_responder_actions"] if fnmatch.fnmatch(a.lower(), b.lower()) or fnmatch.fnmatch(b.lower(), a.lower())), None)
                if hit:
                    f.append(finding("PC008", ps, f"statement {sid} allows {a}, which a responder set must never hold"))
                elif not is_read_like(a, rules["read_prefixes"]) and not has_cond:
                    f.append(finding("PC008", ps, f"statement {sid} allows {a} with no Condition that limits where it applies"))
            if a.lower() == "iam:passrole" and "*" in resources:
                f.append(finding("PC009", ps, f"statement {sid} allows iam:PassRole on every resource"))
    if typ == "read_only":
        denied = deny_actions(inline)
        for req in rules["required_denies_for_read_only"]:
            if not covers(denied, req):
                f.append(finding("PC007", ps, f"read-only set does not deny {req}"))
    for a in ps.get("assignments") or []:
        if a.get("principal_type") != "GROUP":
            f.append(finding("PC010", ps, f"assignment for {a.get('group') or a.get('user')} is not to a group"))
    if typ == "break_glass":
        if (ps.get("approvers") or 0) < 2:
            f.append(finding("PC011", ps, "break-glass set must record at least two approvers"))
        for a in ps.get("assignments") or []:
            if not str(a.get("group", "")).endswith("-breakglass"):
                f.append(finding("PC011", ps, "break-glass assignment must go to a group whose name ends in -breakglass"))
    elif "AdministratorAccess" in " ".join(ps.get("managed_policies") or []):
        f.append(finding("PC001", ps, "AdministratorAccess is attached outside the break-glass set"))
    return f

def check(state, rules):
    out, names = [], set()
    for ps in state.get("permission_sets", []):
        if ps.get("name") in names:
            out.append(finding("PC000", ps, "duplicate permission set name"))
        names.add(ps.get("name"))
        out += check_set(ps, rules)
    return out

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("state"); ap.add_argument("--rules", default=DEFAULT_RULES); ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    try:
        with open(a.state, encoding="utf-8") as fh: state = json.load(fh)
        with open(a.rules, encoding="utf-8") as fh: rules = json.load(fh)
    except Exception as e:
        print(f"cannot read input: {e}", file=sys.stderr); return 2
    res = check(state, rules)
    if a.json:
        print(json.dumps(res, indent=2))
    else:
        for r in res:
            print(f"{r['severity']} {r['rule']} {r['set']}: {r['message']}")
        print(f"{len(state.get('permission_sets', []))} permission set(s) checked, {sum(1 for r in res if r['severity']=='FAIL')} failure(s)")
    return 1 if any(r["severity"] == "FAIL" for r in res) else 0

if __name__ == "__main__":
    sys.exit(main())
