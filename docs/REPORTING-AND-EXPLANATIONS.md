# Verification reports, proposals and explanations

## Goal

Every scan or control must produce:
- A clear **report** (technical + summary)
- **Explanations** (why it is a problem)
- Concrete fix **proposals**
- A **verification** that the fix works

## Structure of a typical report

```
# Cloud security report - [Date] - [Environment]

## Executive summary
- Critical findings: X
- High findings: Y
- Recommended immediate actions

## Priority findings

### 1. [Finding title]
- **Resource**: arn:...
- **Severity**: Critical
- **Explanation**: Why it is dangerous (possible attack path)
- **Impact**: Unauthorized access / exfiltration / privilege escalation / cost
- **Proposal**: Concrete action (Custodian policy, config, CLI)
- **Verification**: How to confirm it is fixed

## Compliance
- CIS / NIST / etc. score

## History
- Drift since the last scan
```

## Report sources

1. **Prowler**: JSON / HTML / CSV → we parse and enrich with explanations
2. **Cloud Custodian**: dry-run + application results
3. **Custom**: AI-generated summaries (Claude Code / Grok) from the findings

## Proposed pipeline

1. Prowler scan (daily or on-demand)
2. Finding enrichment (explanations + proposals)
3. Markdown / HTML report generation
4. Push to Slack / email / a webhook
5. Custodian policies applied in dry-run, then for real
6. Verification re-scan
7. Evidence archiving

## Example explanations

- **SG open to 0.0.0.0/0 on port 22**: An AI can scan the Internet, find the port, and attempt brute-force attacks or use leaked credentials. Impact: shell access → pivot.
- **Public S3 bucket**: Direct exfiltration or malware drop. Impact: data leak or supply chain.
- **IAM role with ***: Easy escalation + lateral movement. Impact: account takeover.
- **IMDSv1 enabled**: Classic SSRF → theft of temporary credentials. Impact: cloud pivot.

## Verification

Always:
- Custodian dry-run before a destructive action
- Prowler re-scan after the fix
- Before/after comparison in the report

Reports are the proof that the control is effective.
