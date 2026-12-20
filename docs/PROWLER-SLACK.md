# Prowler Integration with Slack

Send Prowler findings to Slack for real-time alerting and team visibility.

## Approaches

### 1. Webhook (simplest)
- Prowler outputs JSON
- Script parses critical/high findings
- Posts summary to Slack incoming webhook

### 2. GitHub Actions + Slack
- Scheduled Prowler scan in Actions
- Upload results or post directly via Slack action

### 3. Prowler Local Server
- Use built-in notifications if available
- Or consume its API/output and forward to Slack

## Example Script Skeleton

See `scripts/prowler_to_slack.py`, or directly `uv run aisec run -i prowler.ocsf.json --notify` (routing by priority, see `aisec/agents/notify.py`).

## Recommended Content in Slack Messages

- Scan date and scope
- Count of critical / high findings
- Top 5 findings with resource and check title
- Link to full report (HTML report or CI artifact)
- Call to action for remediation agent

## Security

- Use Slack incoming webhooks or bot tokens with least privilege
- Never post secrets or full credentials
- Prefer private channels
- Store webhook URL in secrets (GitHub Secrets, env vars)

## Integration with the Platform

- Autonomous loop triggers Slack notification on new critical findings
- Reporting Agent can enrich the message with explanations and proposals
- Drift detection can alert only on new or worsened findings

Prowler + Slack gives immediate visibility. Agents handle the deeper analysis and remediation proposals.
