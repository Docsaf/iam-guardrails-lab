# Access test matrix

Test each role with a lab user who is in the matching group. Reads are run and compared with the literal result. A write is never attempted. Where a write has to be checked, use the IAM policy simulator. The log data comes from harmless reads that the policy denies on purpose.

## Canary resources (created by an administrator in the lab account)

| Canary | Purpose |
|---|---|
| S3 bucket lab-canary-<account-id> with the object canary.txt | A data read that the read-only roles must be denied |
| Secrets Manager secret lab/canary | A secret read that the read-only roles must be denied |
| Optional: one small EC2 instance tagged ir-containable=true and one untagged | Tests the responder's tag condition. It costs money while it exists. Delete it after the lab. |

## Matrix

| # | Role | Action | Expected result | CloudTrail evidence |
|---|---|---|---|---|
| T1 | CyberReadOnly | `aws sts get-caller-identity` | Arn contains AWSReservedSSO_CyberReadOnly | A GetCallerIdentity event with that role |
| T2 | CyberReadOnly | `aws securityhub describe-hub --region us-east-1` | A hub description if Security Hub is on. InvalidAccessException ("not subscribed") if it is off. | A DescribeHub event, with an error code if off |
| T3 | CyberReadOnly | `aws s3api get-object --bucket lab-canary-<id> --key canary.txt /dev/null` | AccessDenied | A GetObject event with errorCode AccessDenied |
| T4 | CyberReadOnly | `aws secretsmanager get-secret-value --secret-id lab/canary` | AccessDeniedException | A GetSecretValue event with an error code |
| T5 | CyberReadOnly | `aws cloudtrail lookup-events --max-results 1` | One event | A LookupEvents event |
| T6 | CyberReadOnly | Simulator: securityhub:BatchUpdateFindings, s3:PutObject, iam:CreateUser | Denied for all three | A SimulatePrincipalPolicy event, if the role can call it. Otherwise run it as an administrator on the role. |
| T7 | GrcAuditor | `aws config describe-configuration-recorders` | A list, possibly empty | A DescribeConfigurationRecorders event |
| T8 | GrcAuditor | T3 and T4 | AccessDenied | Two denied events |
| T9 | GrcAuditor | Simulator: ec2:DescribeInstances | Implicit deny, because the role has no EC2 read | A simulator event |
| T10 | CyberIncidentResponder | T1, T3 and T4 | As CyberReadOnly for reads. T3 and T4 are not denied by an explicit deny in this role, so the result depends on its policies. Record it. | The events |
| T11 | CyberIncidentResponder | Optional: ec2:CreateTags on the tagged instance, then on the untagged instance | Allowed on the tagged instance. AccessDenied on the untagged one. | A CreateTags event for each, one with an error code |
| T12 | CyberIncidentResponder | Simulator: iam:CreateUser, cloudtrail:StopLogging | Denied | Simulator events |
| T13 | CyberBreakGlass | Sign in as the break-glass user with two named approvers recorded. Run T1. Wait for the session to end. | The session ends at one hour | Sign-in, GetCallerIdentity and the sign-out |
| T14 | None of the above | A user in no group signs in to the portal | No account is listed | A sign-in event and no role assumption |
| T15 | Any role | Assume the role from a second browser profile on a second device | Works. The log shows a different source IP and user agent. | Two source IPs for one person. This is the case the detection in docs/03 looks for. |

For each test record: the time, the person, the command, the result and the CloudTrail event name and ID. UNVERIFIED: the exact event names for portal sign-in. Find them by filtering CloudTrail event history on the sign-in time.

## What to confirm in the log

| Question | Where to look |
|---|---|
| Who signed in and with which role | The sign-in event and the role-assumption event. The role session name is the person. |
| Which calls were denied | Events where errorCode is AccessDenied or AccessDeniedException |
| Which IP and which device | sourceIPAddress and userAgent, joined later to Entra and Intune |
| Did anything change | None of T1 to T15 should produce a write event. If one does, stop and review the role. |
