# Permanent updates - The system that never sleeps

Even Microsoft, Apple and Google get breached. At scale, misconfigurations always exist. An AI finds and chains them faster than a human.

Our platform must be **always up to date**, permanently.

## Continuous loop

```
[Daily Prowler scan]
        ↓
   Findings + score
        ↓
[Cloud Custodian]
  - Pull mode (cron)
  - Cloudtrail / periodic mode (Lambda → near real-time)
        ↓
   Actions (notify / remediate / tag)
        ↓
[Reports]
  - Prowler HTML / JSON
  - Generated summary (AI or template)
  - Push to Slack / email / a webhook
        ↓
[Tests]
  - Isolated lab
  - PentAGI validates real exploitability
  - Policies dry-run before activation
        ↓
[Improvement]
  - New policies
  - Custom checks
  - Assistance from Claude Code / Grok / other AI
```

## How to stay up to date

1. **Prowler Local Server**: automatic daily scans (self-hosted).
2. **Cloud Custodian**:
   - Cron for pull policies.
   - Lambda + EventBridge (`cloudtrail` or `periodic` mode) for near real-time on critical events.
3. **Policies as code**: everything is in Git. Claude Code (or another) can propose PRs with new policies or updates.
4. **Reports**: generated automatically, stored, and summarized in the HTML report and in Slack.
5. **Lab**: always available to test without risk.

## Role of the AIs (Claude Code, Grok, etc.)

- Generate / improve Custodian policies from Prowler findings.
- Write custom Prowler checks.
- Produce readable reports from the JSON.
- Propose concrete remediations.
- Maintain the documentation and the tests.

The repo is structured so that any coding AI can contribute cleanly.

## Principle
**Always up to date > perfect once.**
We prefer a platform that runs continuously and improves, even if it is not perfect at the start.
