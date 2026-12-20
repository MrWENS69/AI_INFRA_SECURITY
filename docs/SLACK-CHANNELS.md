# Slack Channels Configuration

Slack is one of the notification transports; e-mail and a generic webhook are in
[NOTIFICATIONS.md](NOTIFICATIONS.md).

Recommended channel structure for Prowler and platform alerts.

## Recommended Channels

| Channel              | Purpose                              | Audience                  | Severity      |
|----------------------|--------------------------------------|---------------------------|---------------|
| `#security-critical` | Critical findings only               | Security + on-call        | Critical      |
| `#security-high`     | High severity findings               | Security team             | High          |
| `#security-reports`  | Daily/weekly summaries and full reports | Security + stakeholders | All           |
| `#security-drift`    | New or worsened findings only        | Security team             | Changes       |
| `#security-lab`      | Lab and testing notifications        | Developers / agents       | Lab only      |

## Webhook Setup

1. Create an Incoming Webhook in Slack for each channel (or use a single bot with channel override).
2. Store webhook URLs in secrets:
   - `SLACK_WEBHOOK_CRITICAL`
   - `SLACK_WEBHOOK_HIGH`
   - `SLACK_WEBHOOK_REPORTS`
3. Never commit webhook URLs.

## Routing Logic

- Critical findings → `#security-critical`
- High findings → `#security-high`
- Full scan summary → `#security-reports`
- Drift / new issues → `#security-drift`
- Agent proposals and lab results → `#security-lab`

## Best Practices

- Use private channels
- Limit membership
- Include links to full reports (HTML report or CI artifacts)
- Avoid posting raw secrets or credentials
- Use threading for detailed discussions
- Integrate with the Reporting Agent for enriched messages

## Example Environment Variables

```bash
SLACK_WEBHOOK_CRITICAL=https://hooks.slack.com/services/...
SLACK_WEBHOOK_HIGH=https://hooks.slack.com/services/...
SLACK_WEBHOOK_REPORTS=https://hooks.slack.com/services/...
```

Channels give clear separation of urgency. Agents can route messages automatically based on severity and type.
