# Threat model — iam-guardrails (template)

Organization-neutral template, v0.2, 12 Dec 2026. Tool: AWS Threat Composer (browser or VS Code). Keep your filled-in copy and the Threat Composer export under `local/` (git-ignored); commit only changes to this template.

Evidence labels: **C** confirmed (seen in your account, or read in this repo's code), **A** assumed (designed but not built or not observed), **U** unknown (not on record).

## 1. System and ownership (fill in your copy)

| Item | Value | Label |
|---|---|---|
| Account | Name, ID, and whether it is the management account | |
| Account owner | The organization accountable for the account | |
| Operator | Who makes changes in the console and the repository | |
| Identity Center | Instance, home Region, identity source | |
| Purpose | Least-privilege Identity Center access, enforced by a policy check in CI, an out-of-pipeline change alert, and a nightly drift check | C |

## 2. Assets

| ID | Asset | Why it matters |
|---|---|---|
| AS1 | Management account control plane (Organizations, Identity Center, billing) | Full control of the org |
| AS2 | Permission sets and account assignments | Decide who gets which role |
| AS3 | Group membership in the Identity Center directory | Decides who receives AS2. cyber-breakglass and any existing admin group are the high-value groups |
| AS4 | Identity Center authentication settings (MFA, session lengths) | Weakening them makes every account easier to take over |
| AS5 | Pipeline apply role iam-guardrails-apply and its trust policy | The one principal allowed to change AS2 without an alert |
| AS6 | Drift read role and its trust policy | Read access to the whole Identity Center configuration |
| AS7 | Jira service-account token in Secrets Manager, and Jira secrets in CI | Lets an attacker read, close or flood alerts |
| AS8 | Alert path: CloudTrail, EventBridge rule iam-guardrails-identity-center-change, Lambda iam-guardrails-alert | Detection of manual changes |
| AS9 | Repository: desired_state.json, policy_rules.json, CI files | The source of truth the pipeline applies |
| AS10 | Break-glass identity and its offline MFA device | Standing path to AdministratorAccess |

## 3. Trust boundaries

| ID | Boundary | Crosses | Label |
|---|---|---|---|
| TB1 | Operator's browser and the Identity Center access portal | Human sign-in, MFA | C |
| TB2 | Identity Center and the account's AWSReservedSSO_ roles | Permission set to role session | C |
| TB3 | CI system (GitHub Actions or Bitbucket) and AWS through OIDC federation | Repo identity to the apply role and the drift role | A — roles not created |
| TB4 | AWS account and Jira Cloud (external SaaS) | Lambda and CI send issue data out, using a token | A — stack not deployed |
| TB5 | Management account and any future member account (G6) | Delegated administration, workload placement | U — decision open |
| TB6 | Break-glass procedure: two approvers, then sign-in | Human approval to admin session | A — approvers not named (C2) |
| TB7 | Repository contributors and the main branch | Pull request review, required check | A — CI not set up (2.7) |

## 4. Data flows (numbered, tied to lab steps)

| ID | Flow | Lab step | Label |
|---|---|---|---|
| DF1 | Operator signs in to the portal, assumes a role | 1.9, T-matrix | C |
| DF2 | Pull request → CI policy check → merge | 2.7–2.8 | A |
| DF3 | Merge → CI assumes iam-guardrails-apply via OIDC → sso-admin writes | 3.8 prep | A |
| DF4 | Manual sso-admin change → CloudTrail → EventBridge → Lambda → reads Jira secret → creates Jira issue | 3.3–3.7 | A |
| DF5 | Nightly 06:00 UTC CI → assumes drift read role via OIDC → reads sso-admin and identitystore → Jira issue on drift | 4.3–4.9 | A |
| DF6 | Break-glass: approvers record approval → break-glass user signs in → CyberBreakGlass, 1 h | C3–C4, T13 | A |
| DF7 | CloudTrail → (later) Sentinel correlation in a non-production tenant | Section 5 | U |

## 5. Gaps found in review, and their status in this repo

| ID | Gap | Status |
|---|---|---|
| G1 | Group membership changes were not alerted or drift-checked | Fixed in code: the rule covers identitystore and sso-directory, every write raises an issue, protected-group IDs mark HIGH; drift check compares protected-group membership. Live event names UNVERIFIED (lab 3.10) |
| G2 | Identity Center settings changes were not watched | Fixed in code: any non-permission sso write is category settings (lab 3.11) |
| G3 | Tampering with the alert path was not watched | Fixed in code: five SNS rules (CloudTrail, the stack's rules, the function, the Jira secret, the pipeline role) plus an on-failure destination. Pattern operators UNVERIFIED until 3.2a |
| G4 | Failed calls were dropped | Fixed in code: access-denied writes raise one issue per principal per day (lab 3.12) |
| G5 | Pipeline exemption used a string prefix | Fixed in code: exact account and role-name match, only for permission-set changes; CloudFormation enforces role ARNs (lab 3.9) |
| G6 | Workloads in the management account | Account decision: use a member account and delegated administration |
| G7 | MFA not required on every sign-in | Account setting |
| G8 | Standing administrator access | Account change: replace with break-glass |

## 6. Seed threats (Threat Composer grammar)

Paste each into Threat Composer as a threat statement. Priority is a first guess.

| ID | Statement | Assets | Gap | Priority |
|---|---|---|---|---|
| T1 | A **member of an admin group with a stolen session** can **add a user to cyber-breakglass or an admin group**, which leads to **standing admin access that no alert or drift run reports**, negatively impacting **AS1, AS3** | AS1, AS3 | G1, G8 | High |
| T2 | An **attacker holding any admin session** can **disable the EventBridge rule, stop CloudTrail or replace the Lambda code before making changes**, which leads to **unalerted permission changes**, negatively impacting **AS8, AS2** | AS8, AS2 | G3 | High |
| T3 | A **repository contributor** can **change a permission set and loosen policy_rules.json in the same pull request**, which leads to **an over-permissive set passing the required check**, negatively impacting **AS9, AS2** | AS9, AS2 | README rule only | High |
| T4 | An **attacker who can create IAM roles** can **create a role whose ARN starts with the allowed pipeline prefix**, which leads to **changes the Lambda ignores**, negatively impacting **AS2, AS8** | AS5, AS8 | G5 | Medium |
| T5 | A **workflow on a fork or another branch** can **assume the apply role through a broad OIDC trust condition**, which leads to **unreviewed writes to Identity Center**, negatively impacting **AS5, AS2** | AS5 | TB3 not built | High |
| T6 | An **attacker with the Jira token** can **close or edit out-of-pipeline issues**, which leads to **hidden unauthorized changes**, negatively impacting **AS7, AS8** | AS7 | — | Medium |
| T7 | A **phished user** can **sign in where context-aware MFA does not prompt**, which leads to **account takeover**, negatively impacting **AS4, AS2** | AS4 | G7 | Medium |
| T8 | A **single insider** can **use break-glass without the second approval**, which leads to **unrecorded admin use**, negatively impacting **AS10, AS1** | AS10 | TB6 is procedural | Medium |
| T9 | An **attacker probing roles** can **retry denied sso-admin calls**, which leads to **reconnaissance that is never reported**, negatively impacting **AS8** | AS8 | G4 | Low |
| T10 | Any **compromise of a workload in the management account** can **reach Organizations and Identity Center directly**, which leads to **org-wide takeover**, negatively impacting **AS1** | AS1 | G6 | High |

## 7. Candidate mitigations (to decide, then map in Threat Composer)

| ID | Mitigation | Covers | Where it lands |
|---|---|---|---|
| M1 | DONE in code — Watch identitystore group-membership and user calls, plus sso settings calls, in the rule and the Lambda; add protected-group membership to the drift check | T1, T7 | Lab 3 and 4 code change |
| M2 | DONE in code — Second rule for alert-path tampering (CloudTrail, EventBridge, Lambda, Secrets Manager) to a different notification route (e.g. SNS email), so disabling one path does not hide it | T2 | Lab 3 |
| M3 | DONE in repo (.github/CODEOWNERS; set the team and branch protection) — CODEOWNERS: Cyber must approve any change to config/policy_rules.json, tools/ and ci/; branch protection with the required check | T3 | Lab 2.7 |
| M4 | DONE in code — CFN AllowedPattern requiring the prefix to end in `/`; match on the exact role ARN | T4 | Lab 3 |
| M5 | OIDC trust: pin `sub` to the repo and the main branch (apply role) or the scheduled workflow (drift role); separate roles for apply and read | T5 | 2.7, 3.8, 4.3 |
| M6 | Jira service account with create-only permission in a dedicated project; token rotation date recorded | T6 | docs/04 |
| M7 | MFA every sign-in (F2) | T7 | now |
| M8 | Break-glass: alert on any CyberBreakGlass sign-in (CloudTrail Federate/assume of AWSReservedSSO_CyberBreakGlass*) | T8 | Lab 3 |
| M9 | DONE in code (one issue per principal per day) — Alert on a burst of AccessDenied for sso-admin | T9 | Lab 3 |
| M10 | Add a member account for the alert and drift workloads; delegated admin for Identity Center (G6) | T10 | before Lab 3 deploy |

## 8. How to use this template

Copy this file to `local/`, fill in Section 1 and the labels, then in Threat Composer create a workspace, enter Sections 1–4 as application info and architecture, paste T1–T10, link M1–M10, and export the JSON to `local/`. Decide G6–G8 and the remaining mitigations before deploying Lab 3.
