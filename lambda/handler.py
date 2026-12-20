"""Alert on IAM Identity Center changes that did not come from the pipeline role.

What raises a Jira issue (one per CloudTrail event, deduplicated by event ID):
  permissions  sso.amazonaws.com permission-set and assignment writes, unless made by an allowed pipeline role
  settings     any other sso.amazonaws.com write (instance, access-control attributes, applications ...), always
  directory    identitystore / sso-directory writes: users, groups, group membership, MFA devices, always.
               A change that names a protected group ID is marked HIGH.
  denied       a failed write with an access-denied error: one issue per principal per UTC day

The pipeline role is exempt only for the permissions category, and only when the session's role matches an
allowed role ARN exactly (account and role name). Prefix matching is not used.

Tampering with this alert path (CloudTrail, the EventBridge rule, this function, the Jira secret) is caught by
separate rules in infra/alert_stack.yaml that notify through SNS, so disabling this function does not hide it.

Environment:
  ALLOWED_ROLE_ARNS     comma-separated IAM role ARNs of the pipeline apply role, e.g. arn:aws:iam::111111111111:role/iam-guardrails-apply
  PROTECTED_GROUP_IDS   comma-separated Identity Center group IDs to mark HIGH (e.g. the break-glass group)
  JIRA_BASE_URL, JIRA_PROJECT, JIRA_SECRET_ARN (a Secrets Manager secret holding {"email": "...", "token": "..."})
UNVERIFIED: exact CloudTrail eventName values for identitystore / sso-directory writes. The handler therefore treats
every non-read call from those sources as a change instead of relying on a fixed list.
"""
import hashlib, json, os, re, sys

PERMISSION_EVENTS = {
    "CreatePermissionSet", "DeletePermissionSet", "UpdatePermissionSet", "ProvisionPermissionSet",
    "AttachManagedPolicyToPermissionSet", "DetachManagedPolicyFromPermissionSet",
    "AttachCustomerManagedPolicyReferenceToPermissionSet", "DetachCustomerManagedPolicyReferenceFromPermissionSet",
    "PutInlinePolicyToPermissionSet", "DeleteInlinePolicyFromPermissionSet",
    "PutPermissionsBoundaryToPermissionSet", "DeletePermissionsBoundaryFromPermissionSet",
    "CreateAccountAssignment", "DeleteAccountAssignment",
}
SSO_SOURCE = "sso.amazonaws.com"
DIRECTORY_SOURCES = {"identitystore.amazonaws.com", "sso-directory.amazonaws.com"}
READ_PREFIXES = ("Get", "List", "Describe", "Search", "BatchGet", "IsMember", "Lookup")
DENIED_CODES = {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "Client.UnauthorizedOperation"}
ASSUMED_ROLE = re.compile(r"^arn:(aws[a-z-]*):sts::(\d{12}):assumed-role/([^/]+)/")
IAM_ROLE = re.compile(r"^arn:(aws[a-z-]*):iam::(\d{12}):role/(?:.*/)?([^/]+)$")

def _env_list(name):
    return [x.strip() for x in os.environ.get(name, "").split(",") if x.strip()]

def principal_of(detail):
    ui = detail.get("userIdentity") or {}
    return ui.get("arn") or ui.get("principalId") or "unknown"

def role_key(arn):
    """(partition, account, role name) for an assumed-role session ARN or an IAM role ARN, else None."""
    m = ASSUMED_ROLE.match(arn or "") or IAM_ROLE.match(arn or "")
    return (m.group(1), m.group(2), m.group(3)) if m else None

def is_pipeline(principal, allowed_role_arns):
    key = role_key(principal)
    if key is None or not ASSUMED_ROLE.match(principal or ""):
        return False
    return any(key == role_key(a) for a in allowed_role_arns if a)

def is_read(event_name):
    return (event_name or "").startswith(READ_PREFIXES)

def classify(detail):
    """Return the category for a CloudTrail record, or None when it is out of scope."""
    source, name = detail.get("eventSource"), detail.get("eventName") or ""
    if source != SSO_SOURCE and source not in DIRECTORY_SOURCES:
        return None
    if is_read(name):
        return None
    if detail.get("errorCode"):
        return "denied" if detail["errorCode"] in DENIED_CODES else None
    if source == SSO_SOURCE:
        return "permissions" if name in PERMISSION_EVENTS else "settings"
    return "directory"

def touches_protected_group(detail, protected_ids):
    blob = json.dumps(detail.get("requestParameters"), default=str) + json.dumps(detail.get("responseElements"), default=str)
    return sorted(g for g in protected_ids if g and g in blob)

def build_issue(detail, category, protected_hits):
    name = detail.get("eventName"); who = principal_of(detail)
    params = json.dumps(detail.get("requestParameters"), default=str)[:1500]
    prefix = "HIGH: protected group changed. " if protected_hits else ""
    titles = {"permissions": "Identity Center permission change outside the pipeline",
              "settings": "Identity Center settings change", "directory": "Identity Center directory change",
              "denied": "Denied Identity Center write attempts"}
    summary = f"{prefix}{titles[category]}: {name} by {who.split('/')[-1] or who}"
    lines = [f"Category: {category}", f"Event: {name}", f"Event source: {detail.get('eventSource')}", f"Principal: {who}",
             f"Time: {detail.get('eventTime')}", f"Source IP: {detail.get('sourceIPAddress')}", f"User agent: {detail.get('userAgent')}",
             f"Event ID: {detail.get('eventID')}", f"Error: {detail.get('errorCode') or '-'}", f"Request: {params}"]
    if protected_hits:
        lines.append(f"Protected group IDs named in the request: {', '.join(protected_hits)}")
    lines += ["", {"permissions": "This change was not made by the pipeline role. Confirm who made it and why. If it was not authorized, revert it by re-running the pipeline, and review the principal's other activity.",
                   "settings": "Identity Center settings are not managed by the pipeline. Confirm the change was planned and approved.",
                   "directory": "Users, groups and memberships are not managed by the pipeline. Confirm the change was planned and approved; for a protected group, treat it as a possible privilege escalation.",
                   "denied": "A principal tried to change Identity Center and was denied. Check whether the attempts are expected and review the principal's other activity."}[category]]
    return summary, "\n".join(lines)

def label_for(detail, category):
    if category == "denied":
        who = principal_of(detail)
        day = str(detail.get("eventTime") or "")[:10].replace("-", "") or "unknown"
        return f"iam-denied-{hashlib.sha256(who.encode()).hexdigest()[:10]}-{day}"
    return "iam-change-" + str(detail.get("eventID", "unknown"))[:40]

def handler(event, context=None, jira=None, allowed_role_arns=None, protected_group_ids=None):
    detail = event.get("detail", event)
    category = classify(detail)
    if category is None:
        return {"action": "ignored", "reason": "read, failed for another reason, or out of scope"}
    allowed = allowed_role_arns if allowed_role_arns is not None else _env_list("ALLOWED_ROLE_ARNS")
    protected = protected_group_ids if protected_group_ids is not None else _env_list("PROTECTED_GROUP_IDS")
    who = principal_of(detail)
    if category == "permissions" and is_pipeline(who, allowed):
        return {"action": "ignored", "reason": "made by the pipeline role"}
    hits = touches_protected_group(detail, protected)
    if jira is None:
        jira = _jira_from_env()
    summary, desc = build_issue(detail, category, hits)
    labels = ["security", "iam-guardrails", f"iam-{category}"] + (["iam-protected-group"] if hits else [])
    if category == "permissions":
        labels.append("out-of-pipeline")
    key, created = jira.create_once(label_for(detail, category), summary, desc, labels)
    return {"action": "ticket", "key": key, "created": created, "principal": who, "category": category, "protected": bool(hits)}

def _jira_from_env():
    import boto3
    try:
        from jira_client import JiraClient          # packaged next to the handler
    except ImportError:
        sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools"))
        from jira_client import JiraClient
    secret = json.loads(boto3.client("secretsmanager").get_secret_value(SecretId=os.environ["JIRA_SECRET_ARN"])["SecretString"])
    return JiraClient(os.environ["JIRA_BASE_URL"], secret["email"], secret["token"], os.environ["JIRA_PROJECT"])

lambda_handler = handler
