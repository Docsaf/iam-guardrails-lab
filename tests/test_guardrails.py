import json, os, subprocess, sys, unittest
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, os.path.join(ROOT, "tools")); sys.path.insert(0, os.path.join(ROOT, "lambda"))
import policy_check as P, drift_check as D, live_state as L, jira_client as J, environment as E
import handler as H

def load(p):
    with open(os.path.join(ROOT, p), encoding="utf-8") as f:
        return json.load(f)

RULES = load("config/policy_rules.json")
EXAMPLE_ENV_PATH = os.path.join(ROOT, "config", "environment.example.json")
EXAMPLE_ENV = E.load_environment(EXAMPLE_ENV_PATH)  # tests never read the git-ignored environment.json

class PolicyCheck(unittest.TestCase):
    def test_good_definition_passes(self):
        self.assertEqual(P.check(load("config/desired_state.json"), RULES), [])

    def test_bad_definition_triggers_every_rule(self):
        rules = {f["rule"] for f in P.check(load("fixtures/bad_state.json"), RULES)}
        for r in ["PC001", "PC002", "PC003", "PC004", "PC005", "PC006", "PC007", "PC008", "PC009", "PC010", "PC011"]:
            self.assertIn(r, rules)

    def test_cli_exit_codes(self):
        py = sys.executable
        ok = subprocess.run([py, os.path.join(ROOT, "tools", "policy_check.py"), os.path.join(ROOT, "config", "desired_state.json")], capture_output=True)
        bad = subprocess.run([py, os.path.join(ROOT, "tools", "policy_check.py"), os.path.join(ROOT, "fixtures", "bad_state.json")], capture_output=True)
        missing = subprocess.run([py, os.path.join(ROOT, "tools", "policy_check.py"), "nope.json"], capture_output=True)
        self.assertEqual((ok.returncode, bad.returncode, missing.returncode), (0, 1, 2))

    def test_admin_allowed_only_in_break_glass(self):
        st = load("config/desired_state.json")
        st["permission_sets"][0]["managed_policies"].append("arn:aws:iam::aws:policy/AdministratorAccess")
        self.assertTrue(any(f["rule"] == "PC001" for f in P.check(st, RULES)))

    def test_read_only_must_deny_data_reads(self):
        st = load("config/desired_state.json")
        st["permission_sets"][0]["inline_policy"]["Statement"] = [st["permission_sets"][0]["inline_policy"]["Statement"][0]]
        self.assertEqual({f["rule"] for f in P.check(st, RULES)}, {"PC007"})

    def test_duration_parser(self):
        self.assertEqual(P.parse_duration_hours("PT4H"), 4)
        self.assertEqual(P.parse_duration_hours("PT90M"), 1.5)
        self.assertIsNone(P.parse_duration_hours("4h"))

class Drift(unittest.TestCase):
    def test_no_drift(self):
        self.assertEqual(D.diff(load("config/desired_state.json"), load("fixtures/live_ok.json"), EXAMPLE_ENV), [])

    def test_detects_each_kind(self):
        kinds = {(x["kind"], x.get("field")) for x in D.diff(load("config/desired_state.json"), load("fixtures/live_drifted.json"), EXAMPLE_ENV)}
        self.assertIn(("changed", "session_duration"), kinds)
        self.assertIn(("changed", "managed_policies"), kinds)
        self.assertIn(("extra_assignment", None), kinds)
        self.assertIn(("extra_in_live", None), kinds)
        self.assertIn(("missing_in_live", None), kinds)

    def test_statement_order_change_is_reported(self):
        live = load("fixtures/live_ok.json")
        live["permission_sets"]["CyberReadOnly"]["inline_policy"]["Statement"].reverse()
        self.assertTrue(D.diff(load("config/desired_state.json"), live, EXAMPLE_ENV))

    def test_cli_exit_codes(self):
        py = sys.executable
        t = os.path.join(ROOT, "tools", "drift_check.py"); d = os.path.join(ROOT, "config", "desired_state.json")
        ok = subprocess.run([py, t, "--desired", d, "--env", EXAMPLE_ENV_PATH, "--live", os.path.join(ROOT, "fixtures", "live_ok.json")], capture_output=True)
        dr = subprocess.run([py, t, "--desired", d, "--env", EXAMPLE_ENV_PATH, "--live", os.path.join(ROOT, "fixtures", "live_drifted.json")], capture_output=True)
        self.assertEqual((ok.returncode, dr.returncode), (0, 1))

class FakeJira:
    def __init__(self, existing=None): self.created, self.existing = [], existing
    def create_once(self, label, summary, desc, extra=()):
        if self.existing: return self.existing, False
        self.created.append((label, summary, desc)); return "SEC-1", True

class Alert(unittest.TestCase):
    ROLES = ["arn:aws:iam::111111111111:role/iam-guardrails-apply"]
    PROTECTED = ["gid-breakglass"]
    def run_event(self, fixture, jira=None, roles=None, **edits):
        e = load(fixture); e["detail"].update(edits)
        j = jira or FakeJira()
        return H.handler(e, jira=j, allowed_role_arns=self.ROLES if roles is None else roles, protected_group_ids=self.PROTECTED), j

    def test_manual_change_raises_ticket(self):
        r, j = self.run_event("fixtures/event_manual_change.json")
        self.assertEqual((r["action"], r["created"], r["category"]), ("ticket", True, "permissions"))
        self.assertIn("UpdatePermissionSet", j.created[0][1]); self.assertIn("alice", j.created[0][2])

    def test_pipeline_change_is_ignored(self):
        r, j = self.run_event("fixtures/event_pipeline_change.json")
        self.assertEqual(r["action"], "ignored"); self.assertEqual(j.created, [])

    def test_lookalike_role_is_not_exempt(self):  # G5
        r, _ = self.run_event("fixtures/event_lookalike_role.json")
        self.assertEqual(r["action"], "ticket")

    def test_pipeline_role_in_another_account_is_not_exempt(self):  # G5
        r, _ = self.run_event("fixtures/event_pipeline_change.json", userIdentity={"type": "AssumedRole", "arn": "arn:aws:sts::222222222222:assumed-role/iam-guardrails-apply/x"})
        self.assertEqual(r["action"], "ticket")

    def test_read_event_is_ignored(self):
        self.assertEqual(self.run_event("fixtures/event_read_only.json")[0]["action"], "ignored")

    def test_protected_group_membership_is_high(self):  # G1
        r, j = self.run_event("fixtures/event_membership_protected.json")
        self.assertEqual((r["category"], r["protected"]), ("directory", True))
        self.assertTrue(j.created[0][1].startswith("HIGH"))

    def test_pipeline_role_is_not_exempt_for_membership(self):  # G1
        r, _ = self.run_event("fixtures/event_membership_protected.json", userIdentity={"type": "AssumedRole", "arn": "arn:aws:sts::111111111111:assumed-role/iam-guardrails-apply/ci"})
        self.assertEqual(r["action"], "ticket")

    def test_directory_read_is_ignored(self):
        self.assertEqual(self.run_event("fixtures/event_membership_protected.json", eventName="ListGroupMemberships")[0]["action"], "ignored")

    def test_settings_change_raises_ticket(self):  # G2
        r, _ = self.run_event("fixtures/event_settings_change.json")
        self.assertEqual(r["category"], "settings")

    def test_denied_write_raises_one_ticket_per_principal_per_day(self):  # G4
        r, j = self.run_event("fixtures/event_denied.json")
        self.assertEqual(r["category"], "denied")
        self.assertTrue(j.created[0][0].startswith("iam-denied-") and j.created[0][0].endswith("-20260302"))
        r2, j2 = self.run_event("fixtures/event_denied.json", eventID="other")
        self.assertEqual(j.created[0][0], j2.created[0][0])

    def test_other_errors_are_ignored(self):
        self.assertEqual(self.run_event("fixtures/event_manual_change.json", errorCode="ValidationException")[0]["action"], "ignored")

    def test_duplicate_event_does_not_create_second_ticket(self):
        r, _ = self.run_event("fixtures/event_manual_change.json", jira=FakeJira(existing="SEC-9"))
        self.assertEqual((r["key"], r["created"]), ("SEC-9", False))

    def test_no_role_configured_alerts_on_everything(self):
        r, j = self.run_event("fixtures/event_pipeline_change.json", roles=[])
        self.assertEqual(len(j.created), 1)

class Environment(unittest.TestCase):
    def test_tracked_config_has_no_account_ids(self):
        import re
        with open(os.path.join(ROOT, "config", "desired_state.json"), encoding="utf-8") as fh:
            text = fh.read()
        self.assertIsNone(re.search(r"\b\d{12}\b", text))

    def test_no_real_account_ids_in_tracked_files(self):
        import re
        allowed = {"111111111111", "222222222222"}
        skip_dirs = {"local", ".git", "__pycache__"}
        found = []
        for dirpath, dirnames, files in os.walk(ROOT):
            dirnames[:] = [d for d in dirnames if d not in skip_dirs]
            for f in files:
                path = os.path.join(dirpath, f)
                if f in ("environment.json", ".DS_Store") or f.endswith((".zip", ".pyc")):
                    continue
                with open(path, encoding="utf-8", errors="ignore") as fh:
                    for m in re.findall(r"(?<![\w-])\d{12}(?![\w-])", fh.read()):
                        if m not in allowed:
                            found.append((os.path.relpath(path, ROOT), m))
        self.assertEqual(found, [])

    def test_alias_resolution(self):
        env = E.load_environment(os.path.join(ROOT, "config", "environment.example.json"))
        self.assertEqual(E.resolve_account("lab", env), "111111111111")
        self.assertEqual(E.resolve_account("222222222222", env), "222222222222")
        with self.assertRaises(KeyError): E.resolve_account("nope", env)

    def test_protected_group_over_limit(self):
        live = load("fixtures/live_ok.json"); live["groups"]["cyber-breakglass"] = ["a", "b"]
        kinds = {x["kind"] for x in D.diff(load("config/desired_state.json"), live, EXAMPLE_ENV)}
        self.assertIn("group_over_limit", kinds); self.assertIn("unexpected_member", kinds)

    def test_missing_protected_group(self):
        live = load("fixtures/live_ok.json"); live["groups"] = {}
        kinds = {x["kind"] for x in D.diff(load("config/desired_state.json"), live, EXAMPLE_ENV)}
        self.assertIn("protected_group_missing", kinds)

class JiraClientTests(unittest.TestCase):
    def test_create_once_searches_then_creates(self):
        calls = []
        def transport(method, url, headers, body):
            calls.append((method, url.split("?")[0], body))
            if method == "GET": return 200, {"issues": []}
            return 201, {"key": "SEC-7"}
        j = J.JiraClient("https://example.atlassian.net/", "a@example.com", "tok", "SEC", transport=transport)
        self.assertEqual(j.create_once("lbl", "sum", "desc", ["x"]), ("SEC-7", True))
        self.assertEqual([c[0] for c in calls], ["GET", "POST"])
        self.assertEqual(calls[1][2]["fields"]["labels"], ["lbl", "x"])
        self.assertTrue(j.headers["Authorization"].startswith("Basic "))

    def test_existing_open_issue_is_reused(self):
        j = J.JiraClient("https://example.atlassian.net", "a@example.com", "tok", "SEC", transport=lambda m, u, h, b: (200, {"issues": [{"key": "SEC-3"}]}))
        self.assertEqual(j.create_once("lbl", "s", "d"), ("SEC-3", False))

    def test_http_error_raises(self):
        j = J.JiraClient("https://example.atlassian.net", "a@example.com", "tok", "SEC", transport=lambda m, u, h, b: (401, {"error": "no"}))
        with self.assertRaises(RuntimeError): j.find_open("x")

class FakeSso:
    def can_paginate(self, op): return False
    def list_permission_sets(self, InstanceArn): return {"PermissionSets": ["ps1"]}
    def describe_permission_set(self, InstanceArn, PermissionSetArn): return {"PermissionSet": {"Name": "CyberReadOnly", "SessionDuration": "PT4H"}}
    def list_managed_policies_in_permission_set(self, InstanceArn, PermissionSetArn): return {"AttachedManagedPolicies": [{"Arn": "arn:aws:iam::aws:policy/SecurityAudit", "Name": "SecurityAudit"}]}
    def get_inline_policy_for_permission_set(self, InstanceArn, PermissionSetArn): return {"InlinePolicy": json.dumps({"Version": "2012-10-17", "Statement": []})}
    def get_permissions_boundary_for_permission_set(self, InstanceArn, PermissionSetArn): raise Exception("ResourceNotFoundException")
    def list_accounts_for_provisioned_permission_set(self, InstanceArn, PermissionSetArn): return {"AccountIds": ["111111111111"]}
    def list_account_assignments(self, InstanceArn, AccountId, PermissionSetArn): return {"AccountAssignments": [{"AccountId": AccountId, "PrincipalType": "GROUP", "PrincipalId": "gid-1"}]}
class FakeIdc:
    def can_paginate(self, op): return False
    def describe_group(self, IdentityStoreId, GroupId): return {"DisplayName": "cyber-readonly"}
    def get_group_id(self, IdentityStoreId, AlternateIdentifier):
        name = AlternateIdentifier["UniqueAttribute"]["AttributeValue"]
        if name == "gone": raise type("ResourceNotFoundException", (Exception,), {})("not found")
        return {"GroupId": "gid-" + name}
    def list_group_memberships(self, IdentityStoreId, GroupId): return {"GroupMemberships": [{"MemberId": {"UserId": "u1"}}]}
    def describe_user(self, IdentityStoreId, UserId): return {"UserName": "breakglass-01"}

class LiveState(unittest.TestCase):
    def test_normalizes_api_responses(self):
        s = L.fetch_live_state(FakeSso(), FakeIdc(), "arn:aws:sso:::instance/x", "d-123")
        ps = s["permission_sets"]["CyberReadOnly"]
        self.assertEqual(ps["session_duration"], "PT4H")
        self.assertEqual(ps["assignments"], [{"group": "cyber-readonly", "account": "111111111111", "principal_type": "GROUP"}])
        self.assertIsNone(ps["permissions_boundary"])

    def test_group_members(self):
        self.assertEqual(L.fetch_group_members(FakeIdc(), "d-123", ["cyber-breakglass", "gone"]), {"cyber-breakglass": ["breakglass-01"], "gone": None})

if __name__ == "__main__":
    unittest.main()
