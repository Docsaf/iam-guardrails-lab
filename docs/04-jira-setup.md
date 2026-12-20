# Jira setup for the alerts

Replace the placeholders with your Jira site, project and workflow. Give the service account create and browse permission in this project only, and record the token's rotation date.

1. Choose or create a project for these issues, with a project key. Use the issue type the receiving team already works with.
2. Create an Atlassian service account for the integration, with permission to create and search issues in that project only.
3. Create an API token for that account. Check the current Atlassian guidance for token type and expiry.
4. Store the account email and the token in one Secrets Manager secret as {"email": "...", "token": "..."}. Never store them in the repository or in a pipeline variable that people can read.
5. Give the Lambda role read access to that one secret. The stack in infra/alert_stack.yaml does this.
6. Labels used by the tools: iam-guardrails, security, out-of-pipeline for alerts, iam-drift for drift, and iam-change-<event id> on each alert so the same event never creates a second issue.
7. Optional: a Jira Automation rule that assigns issues with the label iam-guardrails to the on-call for the receiving team and sets a due date. UNVERIFIED: the rule options available on your plan.
8. Useful searches.

| Purpose | JQL |
|---|---|
| Open alerts | project = SEC AND labels = iam-guardrails AND statusCategory != Done |
| Alerts from changes outside the pipeline | project = SEC AND labels = out-of-pipeline ORDER BY created DESC |
| Open drift | project = SEC AND labels = iam-drift AND statusCategory != Done |

An alternative that avoids a token in AWS: use a Jira Automation incoming webhook and have the Lambda post to it. UNVERIFIED: that incoming webhooks are available on your plan.
