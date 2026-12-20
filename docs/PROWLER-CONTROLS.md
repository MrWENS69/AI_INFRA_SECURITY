# Prowler Controls Implementation

Prowler is the primary detection engine. This document describes how to run, customize and extend its controls.

## Core Usage

```bash
# Multi-cloud scan
prowler aws
prowler azure
prowler gcp
prowler kubernetes

# Specific checks
prowler aws --checks check11,check12

# Compliance frameworks
prowler aws --compliance cis_1.5_aws
```

## High-Priority Controls to Enforce

- Public S3 / storage buckets
- Open security groups (SSH, RDP, databases)
- IMDSv1 enabled
- Missing MFA on root / privileged users
- Unencrypted databases and volumes
- Publicly accessible RDS / databases
- Overly permissive IAM policies
- Kubernetes privileged pods and missing network policies
- Exposed secrets

## Custom Checks

Prowler supports custom checks. Place them in a custom folder and reference them.

Example structure:
```
prowler/custom_checks/
├── aws/
├── kubernetes/
└── ...
```

## Integration with the Platform

1. Scheduled scans (GitHub Actions or cron)
2. JSON/CSV output parsed by agents
3. Findings mapped to vulnerability catalog
4. High/critical findings trigger remediation agent
5. Results stored and compared for drift detection
6. Reports generated automatically

## Continuous Mode

- Prowler Local Server for ongoing operation
- Event-driven where possible
- Agents consume results in the autonomous loop

## Next Steps

- Add custom checks for AI services and vector databases
- Map every item in the vulnerability catalog to at least one Prowler check
- Automate policy proposals from failed checks

Prowler provides the broad detection baseline. Agents enrich, prioritize and propose fixes.
