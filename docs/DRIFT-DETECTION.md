# Drift Detection

Continuous detection of configuration drift that increases risk.

## What is Drift Here

Any change that:
- Opens a new attack path
- Increases privilege
- Exposes data or services
- Weakens encryption or logging
- Deviates from the last known secure baseline

## Detection Methods

### 1. Periodic Full Comparison
- Run Prowler (or equivalent) on a schedule
- Diff current findings against the previous run
- Flag new, worsened or reappeared issues

### 2. Event-Driven
- Consume CloudTrail / Azure Activity Log / GCP Audit Logs
- React to high-risk API calls (AuthorizeSecurityGroupIngress, PutBucketPolicy, CreateRole, etc.)
- Trigger targeted re-scan or immediate policy check

### 3. Infrastructure-as-Code Drift
- Compare live state vs Terraform / CloudFormation / Kubernetes manifests
- Tools: terraform plan, cloudformation drift detection, kubectl diff

### 4. Policy Drift
- Cloud Custodian in pull or event mode
- Detect resources that no longer match the desired policy

## High-Priority Drift Events

- New 0.0.0.0/0 security group rule
- Bucket or storage made public
- New admin or highly privileged role / policy attachment
- IMDSv1 enabled
- Public IP assigned to sensitive resource
- Database made publicly accessible
- MFA removed
- Encryption disabled
- New public load balancer or API endpoint

## Implementation Plan

1. Store last scan results (JSON) as baseline
2. On each new scan, compute delta
3. Enrich delta with attack-path context
4. Notify via Slack (#security-drift) and e-mail
5. Trigger Remediation Agent for automatic proposals
6. Optional: auto-remediate low-risk drift with full audit

## Integration with Agents

- Vulnerability Agent consumes the delta
- Research Agent checks if the change matches known exploit patterns
- Reporting Agent produces a drift-specific summary
- Continuous Improvement Agent updates the baseline after approved fixes

## Evidence

Every drift event records:
- What changed
- When
- Who / what principal
- Risk increase
- Proposed or applied fix
- Verification result

Drift detection turns the platform from periodic scanning into near-real-time risk control.
