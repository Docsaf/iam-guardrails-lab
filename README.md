# iam-guardrails-lab

A lab for keeping AWS IAM Identity Center permissions least-privilege and under change control: a build that fails on over-permissive permission sets, an alert when a change does not come through the pipeline, and a nightly drift check. Alerts go to Jira. A test matrix and Sentinel queries show how to generate and correlate the log data.

The repository is organization-neutral. Your account IDs, instance ARN, identity store ID, pipeline role and protected-group members live in `config/environment.json`, which is git-ignored (start from `config/environment.example.json`). Run logs and your filled-in threat model go in `local/`, also git-ignored.

## What is tested

```
python -m unittest discover -s tests          # 33 tests, no cloud access needed
python tools/policy_check.py config/desired_state.json     # passes
python tools/policy_check.py fixtures/bad_state.json       # fails with 20 findings
python tools/drift_check.py --desired config/desired_state.json --env config/environment.example.json --live fixtures/live_drifted.json
cfn-lint infra/alert_stack.yaml
```

What has not been run: the Lambda and the live drift read in a real account, the Jira calls against a real site, and the CI files. Each needs the lab steps in docs/01-lab-guide.md.

## Layout

| Path | What it holds |
|---|---|
| config | The desired permission sets, the rules, and environment.example.json (copy to environment.json) |
| tools | The policy check, the drift check, the live-state reader and the Jira client |
| lambda | The alert function |
| infra | The CloudFormation stack for the alert |
| ci | GitHub Actions and Bitbucket forms of the pipeline |
| fixtures | A bad definition, drifted live state and sample CloudTrail events |
| docs | The lab guide, the access test matrix, the log correlation queries, the Jira setup and the threat model template |
| .github | CODEOWNERS: security must approve rule, code and CI changes |
| local | Git-ignored: your run log, filled-in threat model and Threat Composer export |
| tests | The unit tests |

## Limits

- The policy check reads the definitions in the repository. It cannot see a change made outside the repository. The drift check and the alert cover that.
- The alert covers permission sets, assignments, Identity Center settings, users, groups and memberships (protected groups marked HIGH), and denied write attempts. Tampering with CloudTrail, the stack's rules, the function, the Jira secret or the pipeline role notifies by SNS, outside the Lambda.
- The tamper rules use EventBridge `$or` and `wildcard` operators, and the directory event names are not yet confirmed in a live account. Lab steps 3.2a and 3.10 confirm them.
- Rules reflect the permission set types in config/policy_rules.json. Change the rules deliberately, in a pull request that Cyber reviews.
- The Identity Center API names in tools/live_state.py are taken from the API reference and are not yet confirmed against your boto3 version, except identitystore get_group_id, which was used in a live account.
