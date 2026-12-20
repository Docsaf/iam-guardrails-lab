# Correlate AWS access logs with Entra, Intune and Defender in Sentinel

Table and column names below are UNVERIFIED. Check them in your workspace before use.

## Boundary

The example uses Microsoft Sentinel with Entra ID, Intune and Defender for Endpoint. Any SIEM that ingests CloudTrail and your identity provider's sign-in logs works the same way; adapt the table and column names.

Keep lab data out of production. If the lab account and its users are not in your production identity provider and device management, a join there returns nothing, and lab logs in a production SIEM add noise and data-handling questions. Two ways to do it properly:

1. Use a non-production tenant (for example a Microsoft 365 developer or test tenant with a trial Sentinel workspace) where the lab users and a test device are enrolled, and federate the lab Identity Center to it. Allow a day of setup.
2. Run the same queries in your production workspace only after the read-only role is granted in production accounts and their CloudTrail already flows into the SIEM, with approval from the workspace owner.

## Sources and join keys

| Source | Sentinel table | Key |
|---|---|---|
| AWS CloudTrail through the S3 connector | AWSCloudTrail | UserIdentityArn (the last part is the session name, usually the UPN), SourceIpAddress, TimeGenerated |
| Entra sign-in logs | SigninLogs | UserPrincipalName, IPAddress, DeviceDetail.deviceId, AppDisplayName |
| Intune | IntuneDevices | AzureADDeviceId, ComplianceState, UserPrincipalName |
| Defender for Endpoint | DeviceInfo, DeviceNetworkEvents, DeviceLogonEvents | AadDeviceId, DeviceName, RemoteUrl, AccountUpn |

Windows devices managed in Intune appear in the Intune tables. Devices managed elsewhere, such as Macs in another management tool, do not.

## Queries

Who used which role, and what was denied.

```kql
AWSCloudTrail
| where TimeGenerated > ago(1d)
| where UserIdentityArn has "AWSReservedSSO_"
| extend Role = extract(@"AWSReservedSSO_(.+?)_[0-9a-f]+", 1, UserIdentityArn),
         Person = tolower(tostring(split(UserIdentityArn, "/")[-1]))
| summarize Calls = count(), Denied = countif(isnotempty(ErrorCode) and ErrorCode has "AccessDenied"),
            IPs = make_set(SourceIpAddress) by Person, Role
```

Cloud activity by someone whose device is not managed or not compliant.

```kql
let aws = AWSCloudTrail
  | where TimeGenerated > ago(1d) and UserIdentityArn has "AWSReservedSSO_"
  | extend UPN = tolower(tostring(split(UserIdentityArn, "/")[-1]))
  | summarize AwsCalls = count(), AwsIPs = make_set(SourceIpAddress) by UPN;
let intune = IntuneDevices
  | summarize arg_max(TimeGenerated, *) by AzureADDeviceId
  | project AzureADDeviceId, ComplianceState, DeviceOS = OS;
SigninLogs
| where TimeGenerated > ago(1d) and AppDisplayName has "AWS"
| extend UPN = tolower(UserPrincipalName), AadDeviceId = tostring(DeviceDetail.deviceId)
| join kind=inner aws on UPN
| join kind=leftouter intune on $left.AadDeviceId == $right.AzureADDeviceId
| project TimeGenerated, UPN, IPAddress, AadDeviceId, ComplianceState, AwsCalls, AwsIPs
```

An empty ComplianceState means the device is not in Intune. That is an unmanaged device reaching the cloud.

Which device reached the AWS sign-in.

```kql
DeviceNetworkEvents
| where TimeGenerated > ago(1d)
| where RemoteUrl has_any ("awsapps.com", "signin.aws.amazon.com")
| summarize Hits = count(), First = min(TimeGenerated), Last = max(TimeGenerated) by DeviceName, InitiatingProcessAccountUpn
```

One person in two places (test T15).

```kql
AWSCloudTrail
| where TimeGenerated > ago(1d) and UserIdentityArn has "AWSReservedSSO_"
| extend Person = tolower(tostring(split(UserIdentityArn, "/")[-1]))
| summarize IPs = dcount(SourceIpAddress), Agents = dcount(UserAgent) by Person, bin(TimeGenerated, 1h)
| where IPs > 1
```

Changes to Identity Center that did not come from the pipeline. This duplicates the Jira alert inside the SIEM.

```kql
AWSCloudTrail
| where EventSource == "sso.amazonaws.com"
| where EventName in ("CreatePermissionSet", "UpdatePermissionSet", "AttachManagedPolicyToPermissionSet", "PutInlinePolicyToPermissionSet", "CreateAccountAssignment", "DeleteAccountAssignment")
| where UserIdentityArn !startswith "arn:aws:sts::<account-id>:assumed-role/iam-guardrails-apply/"
| project TimeGenerated, EventName, UserIdentityArn, SourceIpAddress, UserAgent
```

## Test sequence for the logs

1. Run T1 to T15 from docs/02-access-test-matrix.md. Write the times down.
2. Wait for ingestion. UNVERIFIED: the delay for CloudTrail through S3 into Sentinel. Record it.
3. Run each query for the test window. Each test user should appear with the right role and the denials from T3 and T4.
4. For the device join, repeat T1 once from a managed compliant device and once from an unmanaged one. The second should show an empty ComplianceState.

Cost. CloudTrail delivery to S3, the Sentinel ingestion and the test instance all cost money. Keep the lab short and delete what you create.
