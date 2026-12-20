#!/usr/bin/env python3
"""Compare the desired permission sets with the live ones and report every difference.

Usage:
  python tools/drift_check.py --desired config/desired_state.json --live live.json [--env config/environment.json] [--jira]
  python tools/drift_check.py --desired config/desired_state.json --aws [--env config/environment.json] [--jira]
Account aliases in the desired state are resolved through the environment file (default config/environment.json,
falling back to config/environment.example.json). The instance ARN and identity store ID come from the same file
unless --instance-arn / --identity-store-id are given.
Protected groups (desired_state.json protected_groups, merged with environment protected_groups) are checked for
membership: max_members, and expected_members when the environment lists them (an empty list means the group must be empty).
Exit code 0 when there is no drift, 1 when there is drift, 2 on an input error.
Environment for --jira: JIRA_BASE_URL, JIRA_EMAIL, JIRA_API_TOKEN, JIRA_PROJECT.
"""
import argparse, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from environment import load_environment, resolve_account, protected_groups

def normalize_desired(state, env):
    out = {}
    for ps in state.get("permission_sets", []):
        out[ps["name"]] = {
            "session_duration": ps.get("session_duration"),
            "managed_policies": sorted(ps.get("managed_policies") or []),
            "inline_policy": ps.get("inline_policy") or None,
            "permissions_boundary": ps.get("permissions_boundary") or None,
            "assignments": sorted({(a["group"], resolve_account(acct, env)) for a in ps.get("assignments", []) for acct in a.get("accounts", [])}),
        }
    return out

def normalize_live(live):
    out = {}
    for name, ps in live.get("permission_sets", {}).items():
        out[name] = {
            "session_duration": ps.get("session_duration"),
            "managed_policies": sorted(ps.get("managed_policies") or []),
            "inline_policy": ps.get("inline_policy") or None,
            "permissions_boundary": ps.get("permissions_boundary") or None,
            "assignments": sorted({(a["group"], a["account"]) for a in ps.get("assignments", [])}),
        }
    return out

def diff(desired, live, env=None):
    env = env if env is not None else load_environment()
    d, l, drifts = normalize_desired(desired, env), normalize_live(live), []
    for name in sorted(set(d) | set(l)):
        if name not in l:
            drifts.append({"kind": "missing_in_live", "set": name, "detail": "defined in code, not found in Identity Center"}); continue
        if name not in d:
            drifts.append({"kind": "extra_in_live", "set": name, "detail": "exists in Identity Center, not defined in code"}); continue
        for field in ("session_duration", "managed_policies", "inline_policy", "permissions_boundary"):
            if d[name][field] != l[name][field]:
                drifts.append({"kind": "changed", "set": name, "field": field, "desired": d[name][field], "live": l[name][field]})
        extra = sorted(set(l[name]["assignments"]) - set(d[name]["assignments"]))
        missing = sorted(set(d[name]["assignments"]) - set(l[name]["assignments"]))
        for g, acct in extra:
            drifts.append({"kind": "extra_assignment", "set": name, "detail": f"{g} on {acct} is assigned but not in code"})
        for g, acct in missing:
            drifts.append({"kind": "missing_assignment", "set": name, "detail": f"{g} on {acct} is in code but not assigned"})
    drifts += group_drift(protected_groups(desired, env), live.get("groups"))
    return drifts

def group_drift(protected, live_groups):
    """Membership checks for protected groups. live_groups is {name: [user names] or None}; absent means not collected."""
    out = []
    if live_groups is None:
        return out
    for name, spec in sorted(protected.items()):
        members = live_groups.get(name, None) if name in live_groups else None
        if members is None:
            out.append({"kind": "protected_group_missing", "set": name, "detail": "protected group not found in the directory"}); continue
        limit = spec.get("max_members")
        if limit is not None and len(members) > limit:
            out.append({"kind": "group_over_limit", "set": name, "detail": f"{len(members)} member(s), limit {limit}: {', '.join(members)}"})
        if "expected_members" in spec:
            exp = set(spec.get("expected_members") or [])
            for u in sorted(set(members) - exp):
                out.append({"kind": "unexpected_member", "set": name, "detail": f"{u} is a member but not expected"})
            for u in sorted(exp - set(members)):
                out.append({"kind": "missing_member", "set": name, "detail": f"{u} is expected but not a member"})
    return out

def describe(drifts):
    lines = []
    for x in drifts:
        if x["kind"] == "changed":
            lines.append(f"- {x['set']}: {x['field']} differs. Desired {json.dumps(x['desired'])[:200]} but live {json.dumps(x['live'])[:200]}")
        else:
            lines.append(f"- {x['set']}: {x['kind']}: {x['detail']}")
    return "\n".join(lines)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--desired", required=True); ap.add_argument("--live"); ap.add_argument("--aws", action="store_true")
    ap.add_argument("--instance-arn"); ap.add_argument("--identity-store-id"); ap.add_argument("--env"); ap.add_argument("--jira", action="store_true")
    a = ap.parse_args()
    try:
        env = load_environment(a.env)
        with open(a.desired, encoding="utf-8") as fh: desired = json.load(fh)
        if a.aws:
            import boto3
            from live_state import fetch_live_state, fetch_group_members
            region = env.get("region")
            store = a.identity_store_id or env["identity_store_id"]
            ids = boto3.client("identitystore", region_name=region)
            live = fetch_live_state(boto3.client("sso-admin", region_name=region), ids, a.instance_arn or env["instance_arn"], store)
            live["groups"] = fetch_group_members(ids, store, sorted(protected_groups(desired, env)))
        else:
            with open(a.live, encoding="utf-8") as fh: live = json.load(fh)
        drifts = diff(desired, live, env)
    except Exception as e:
        print(f"input error: {e}", file=sys.stderr); return 2
    if not drifts:
        print("no drift"); return 0
    text = describe(drifts)
    print(f"{len(drifts)} difference(s)\n{text}")
    if a.jira:
        from jira_client import JiraClient
        j = JiraClient(os.environ["JIRA_BASE_URL"], os.environ["JIRA_EMAIL"], os.environ["JIRA_API_TOKEN"], os.environ["JIRA_PROJECT"])
        key, created = j.create_once("iam-drift", "Identity Center drift: live permission sets differ from code", text, ["security", "iam-guardrails"])
        print(f"Jira {key} ({'created' if created else 'already open'})")
    return 1

if __name__ == "__main__":
    sys.exit(main())
