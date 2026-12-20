# Lab: execute the access runbook, then guardrails, alerts and drift

Operator: the person who administers IAM Identity Center for your organization. An assistant may read screens to check each result; record in your run log who made each change.

Before you start: copy `config/environment.example.json` to `config/environment.json` (git-ignored) and fill in your Region, Identity Center instance ARN, identity store ID, account aliases and pipeline role ARN. Keep your run log and threat-model instance under `local/` (also git-ignored). Nothing organization-specific goes in tracked files.

## 0. Record the starting state (read only)

| Item | Observed |
|---|---|
| Account | Name, ID, and whether it is the organization's management account |
| IAM Identity Center | Instance type and ID, home Region, identity source |
| Groups | Existing groups and who created them |
| Permission sets | Existing sets, especially any with AdministratorAccess |
| Root user | MFA state and whether access keys exist |
| Security Hub | On or off in the home Region |

If you find standing administrator access (a group holding AdministratorAccess), that is what the runbook removes. Decide its future in step 1.10.

## 1. Execute the runbook (you, with Cowork)

Definition of done for Part 1 is in section 6. Every step below is one action and one result to check.

| # | Action | Expected result |
|---|---|---|
| 1.1 | In IAM Identity Center, open Groups and each existing admin group. Record the members. [ ] | A list, which may be empty or may hold you. |
| 1.2 | Open AWS accounts. Open the account. Record the permission sets assigned to each existing group. [ ] | For example AdministratorAccess assigned to an admin group, or nothing. |
| 1.3 | Open Settings, then Authentication. Read the MFA setting. [ ] | A setting for when users are prompted for MFA. Record it. Required for all sign-ins is the target. |
| 1.4 | Create four groups: cyber-readonly, cyber-ir, grc-auditors, cyber-breakglass. [ ] | Your existing groups plus four. |
| 1.5 | Create the permission sets CyberReadOnly, GrcAuditor, CyberIncidentResponder and CyberBreakGlass from config/desired_state.json, with the session durations in that file. [ ] | Your existing sets plus four. |
| 1.6 | Before assigning, run `python tools/policy_check.py config/desired_state.json`. [ ] | 0 failures. This is the same check the pipeline will run. |
| 1.7 | Assign each new group to the account with its permission set. [ ] | Four new assignments. |
| 1.8 | Create two test users in the Identity Center directory, each with a mailbox you control. Add one to cyber-readonly and one to cyber-ir. [ ] | Both users appear in their groups. |
| 1.9 | Sign in to the access portal as the cyber-readonly user. Open the account. [ ] | The role CyberReadOnly is listed and nothing else. |
| 1.10 | Decide what to do about any existing AdministratorAccess group. Your options: keep it for your own admin identity only, or replace it with CyberBreakGlass and an empty group. [ ] | A decision recorded in the log. |

## 2. Lab: the guardrail that fails the build

Purpose: a change that makes a permission set more permissive cannot merge.

| # | Action | Expected result |
|---|---|---|
| 2.1 | In the lab folder run `python -m unittest discover -s tests`. [ ] | All tests pass (33). |
| 2.2 | Run `python tools/policy_check.py config/desired_state.json`. [ ] | 4 permission sets checked, 0 failures, exit code 0. |
| 2.3 | Run `python tools/policy_check.py fixtures/bad_state.json`. [ ] | 20 failures. Read each one. They cover AdministratorAccess on a read set, a 12-hour session, a service wildcard, a NotAction statement, a missing data-read deny, a responder with unlimited actions, an assignment to a user, and a break-glass set with one approver. Exit code 1. |
| 2.4 | In a copy of the desired state, add "arn:aws:iam::aws:policy/AdministratorAccess" to CyberReadOnly and run the check. [ ] | Failure PC001 on CyberReadOnly. |
| 2.5 | In a copy, change CyberReadOnly's session_duration to PT12H. [ ] | Failure PC005. |
| 2.6 | In a copy, delete the DenyDataReads statement from CyberReadOnly. [ ] | Three PC007 failures. |
| 2.7 | Put the repository in the CI system. Copy ci/github-actions.yml or ci/bitbucket-pipelines.yml. Make the policy-check job a required check on pull requests. [ ] | A pull request that contains the change from 2.4 shows a failed required check and cannot merge. |
| 2.8 | Open that failing pull request and read the job output. [ ] | The same findings as step 2.4, one line each. |

Rules and what each one prevents.

| Rule | Fails when |
|---|---|
| PC001 | A managed policy is not on the allowlist for the set type, or AdministratorAccess is outside break-glass |
| PC002 | An Allow statement uses Action * |
| PC003 | An Allow statement grants a whole high-risk service such as iam:* |
| PC004 | An Allow statement uses NotAction |
| PC005 | The session is longer than the limit for the set type |
| PC006 | A read-only set allows a non-read action |
| PC007 | A read-only set does not deny object, secret and key reads |
| PC008 | A responder set holds a forbidden action, or a write with no Condition |
| PC009 | iam:PassRole is allowed on every resource |
| PC010 | An assignment is to a user and not to a group |
| PC011 | Break-glass has fewer than two approvers or goes to a group not named -breakglass |

## 3. Lab: the alert on a change that did not come through the pipeline

Purpose: any permission set or assignment change made by someone other than the pipeline role raises a Jira issue; any user, group, membership or Identity Center settings change raises one whoever made it (membership of a protected group is marked HIGH); denied write attempts raise one issue per principal per day; and tampering with the alert path itself notifies by SNS email, outside the Lambda.

Prerequisites. A Jira project for the issues (docs/04-jira-setup.md). A service account token in a Secrets Manager secret. The Lambda package. The pipeline apply role (default name iam-guardrails-apply). The ID of the cyber-breakglass group (Groups → cyber-breakglass → Group ID). An email address for tamper alerts.

| # | Action | Expected result |
|---|---|---|
| 3.1 | Create the Lambda package: zip tools/jira_client.py and lambda/handler.py at the top level, and upload it. [ ] | A zip in the bucket. |
| 3.2 | Deploy infra/alert_stack.yaml in the Identity Center home Region. Parameters: PipelineRoleArns (exact role ARN, not a prefix), PipelineRoleName, ProtectedGroupIds (the break-glass group ID), AlertEmail, the Jira values, JiraSecretName, CodeBucket, CodeKey. Confirm the SNS subscription email. [ ] | CREATE_COMPLETE: one Identity Center rule and function, five tamper rules, one SNS topic. |
| 3.2a | Before relying on the tamper rules, check each pattern in CloudShell with `aws events test-event-pattern` against a sample event. UNVERIFIED: the `$or` and `wildcard` pattern operators and Lambda's versioned event names (for example UpdateFunctionCode20150331v2). [ ] | true for a matching sample, false for a non-matching one. |
| 3.3 | In the function's test tab, run it with fixtures/event_manual_change.json. [ ] | The result shows action ticket and a Jira key. The issue exists in Jira. |
| 3.4 | Run it with fixtures/event_pipeline_change.json. [ ] | The result shows ignored, made by the pipeline role. No issue. |
| 3.5 | Run it with fixtures/event_manual_change.json again. [ ] | The result shows created false and the same key. No duplicate. |
| 3.6 | In the console, as an administrator, change the description of the lab permission set GrcAuditor. This is a harmless real change. [ ] | Within a few minutes a Jira issue appears naming UpdatePermissionSet and your session. UNVERIFIED: the delay. Record it. |
| 3.7 | Set the description back by hand. [ ] | A second issue appears. |
| 3.8 | Make the same description change through the apply role from the CLI. [ ] | No issue. |
| 3.9 | Run the function with fixtures/event_lookalike_role.json. [ ] | ticket. A role named iam-guardrails-apply-x is not exempt. |
| 3.10 | Add a test user to cyber-breakglass, then remove it. [ ] | Two Jira issues starting HIGH, labeled iam-protected-group. UNVERIFIED: the eventSource and eventName the console records (identitystore or sso-directory). Record them. |
| 3.11 | Change a harmless Identity Center setting and set it back. [ ] | Two issues in category settings. |
| 3.12 | As the cyber-readonly test user, try to change a permission set from the CLI twice. [ ] | One issue in category denied for that user and day, not two. |
| 3.13 | Disable the stack's identity-center-change rule, then enable it again. [ ] | An SNS email for each call, with no Jira issue (the Lambda is not involved). |
| 3.14 | Make the Jira call fail once (for example a wrong project key in a test stack). [ ] | After retries, an SNS email from the function's on-failure destination. |

Create the apply role before step 3.8 and trust it only for the pipeline: pin the OIDC `sub` claim to your repository and its main branch. Any change to that role's trust or policies, and any new role whose name starts with the same name, notifies by SNS.

## 4. Lab: the nightly drift check

Purpose: if the live permission sets differ from the code for any reason, including a change nobody noticed, a Jira issue is raised the same night.

| # | Action | Expected result |
|---|---|---|
| 4.1 | Run `python tools/drift_check.py --desired config/desired_state.json --env config/environment.example.json --live fixtures/live_ok.json`. [ ] | no drift, exit code 0. |
| 4.2 | Run it with fixtures/live_drifted.json. [ ] | 8 differences: a session duration, an extra managed policy, an extra assignment, a set that is not in code, a set that is missing, and the protected group cyber-breakglass over its limit with two unexpected members. Exit code 1. |
| 4.3 | Create a read-only role for the check and allow it only the sso-admin and identitystore read actions the tool uses. Trust it for the repository. [ ] | The role exists. Record its ARN. |
| 4.4 | Run `python tools/drift_check.py --desired config/desired_state.json --env config/environment.json --aws` under that role. The role also needs identitystore:GetGroupId, ListGroupMemberships and DescribeUser for the protected-group check. [ ] | no drift, once the live sets match the code. |
| 4.5 | In the console change CyberReadOnly's session duration to 5 hours. [ ] | A harmless change. |
| 4.6 | Run the same command. [ ] | One difference: session_duration, desired PT4H, live PT5H. Exit code 1. |
| 4.7 | Add --jira with the Jira variables. [ ] | A Jira issue labeled iam-drift. Run it again and confirm that no second issue appears. |
| 4.8 | Reset the session duration to 4 hours and run it again. [ ] | no drift. |
| 4.9 | Turn on the nightly schedule in CI. [ ] | The job runs at 06:00 UTC. Record the first result. |

## 5. Test other roles and generate log data

See docs/02-access-test-matrix.md and docs/03-log-correlation.md.

## 6. Definition of done

| # | Condition | Evidence |
|---|---|---|
| D1 | Runbook steps 1.4 to 1.9 are done in the account, and the decision on standing admin access is recorded | run log |
| D2 | The good definition passes and the bad fixture fails, and a pull request with an over-permissive change cannot merge | test output, the pull request |
| D3 | A manual change raised a Jira issue within minutes, a pipeline change raised none, and a repeat raised no duplicate | Jira, the function's results |
| D4 | A deliberate change was found by the drift check, raised one issue, and the reset cleared it | output, Jira |
| D5 | The nightly drift job and the policy check run in CI under federation, with no stored cloud key | CI configuration |
| D6 | The access test matrix is complete and the log events are in CloudTrail | the matrix |
| D7 | The correlation queries return rows for the test users | query output |
| D8 | Every UNVERIFIED item is confirmed or corrected | log |
