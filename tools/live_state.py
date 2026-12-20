"""Read the live Identity Center configuration and normalize it to the same shape as the desired state.
UNVERIFIED: parameter and response names are taken from the sso-admin and identitystore API references and must be
checked against the boto3 version you use. Tests use fake clients."""
import json

def _paginate(client, op, key, **kw):
    out = []
    if client.can_paginate(op):
        for page in client.get_paginator(op).paginate(**kw):
            out += page.get(key, [])
    else:
        out = getattr(client, op)(**kw).get(key, [])
    return out

def fetch_live_state(sso_admin, identitystore, instance_arn, identity_store_id):
    group_names = {}
    def group_name(gid):
        if gid not in group_names:
            group_names[gid] = identitystore.describe_group(IdentityStoreId=identity_store_id, GroupId=gid)["DisplayName"]
        return group_names[gid]
    sets = {}
    for ps_arn in _paginate(sso_admin, "list_permission_sets", "PermissionSets", InstanceArn=instance_arn):
        d = sso_admin.describe_permission_set(InstanceArn=instance_arn, PermissionSetArn=ps_arn)["PermissionSet"]
        managed = [m["Arn"] for m in _paginate(sso_admin, "list_managed_policies_in_permission_set", "AttachedManagedPolicies", InstanceArn=instance_arn, PermissionSetArn=ps_arn)]
        inline = sso_admin.get_inline_policy_for_permission_set(InstanceArn=instance_arn, PermissionSetArn=ps_arn).get("InlinePolicy") or None
        try:
            boundary = sso_admin.get_permissions_boundary_for_permission_set(InstanceArn=instance_arn, PermissionSetArn=ps_arn).get("PermissionsBoundary")
        except Exception:
            boundary = None
        assignments = []
        for acct in _paginate(sso_admin, "list_accounts_for_provisioned_permission_set", "AccountIds", InstanceArn=instance_arn, PermissionSetArn=ps_arn):
            for a in _paginate(sso_admin, "list_account_assignments", "AccountAssignments", InstanceArn=instance_arn, AccountId=acct, PermissionSetArn=ps_arn):
                if a.get("PrincipalType") == "GROUP":
                    assignments.append({"group": group_name(a["PrincipalId"]), "account": acct, "principal_type": "GROUP"})
                else:
                    assignments.append({"group": a.get("PrincipalId"), "account": acct, "principal_type": a.get("PrincipalType")})
        sets[d["Name"]] = {"session_duration": d.get("SessionDuration", "PT1H"), "managed_policies": managed,
                           "inline_policy": json.loads(inline) if inline else None, "permissions_boundary": boundary, "assignments": assignments}
    return {"permission_sets": sets}

def fetch_group_members(identitystore, identity_store_id, group_names):
    """Return {group_name: sorted user names} for the named groups; a group that does not exist maps to None.
    CONFIRMED in a live account: get_group_id with a displayName alternate identifier.
    UNVERIFIED: list_group_memberships / describe_user response shapes against your boto3 version."""
    out = {}
    for name in group_names:
        try:
            gid = identitystore.get_group_id(IdentityStoreId=identity_store_id,
                                             AlternateIdentifier={"UniqueAttribute": {"AttributePath": "displayName", "AttributeValue": name}})["GroupId"]
        except Exception as e:
            if "ResourceNotFound" in type(e).__name__ or "ResourceNotFound" in str(e):
                out[name] = None
                continue
            raise
        members = []
        for m in _paginate(identitystore, "list_group_memberships", "GroupMemberships", IdentityStoreId=identity_store_id, GroupId=gid):
            uid = (m.get("MemberId") or {}).get("UserId")
            if uid:
                members.append(identitystore.describe_user(IdentityStoreId=identity_store_id, UserId=uid).get("UserName", uid))
        out[name] = sorted(members)
    return out
