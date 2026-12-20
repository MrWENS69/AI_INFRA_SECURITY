# Kubernetes, GitHub, GitLab and tickets

Extended coverage to test, control and secure K8s, Git platforms and ticket workflows.

## Kubernetes

### Priority vectors
- Overly permissive RBAC (cluster-admin, wildcards)
- Service accounts with token auto-mount
- Privileged pods, hostNetwork, hostPID, hostPath
- Missing Network Policies
- Exposed Dashboard / API server
- Plaintext secrets in etcd / configs / images
- Unused admission controllers (OPA/Gatekeeper, Kyverno)
- Unscanned images

### Controls
- Prowler Kubernetes checks
- Custodian / Kyverno / Gatekeeper policies
- Agents that explore privilege escalation and escape paths

## GitHub / GitLab

### Vectors
- Secrets in the code / history / actions
- Overly broad permissions on repos, orgs, runners
- Poorly secured actions / pipelines (OIDC, exposed self-hosted runners)
- Missing or weak branch protection
- Ignored Dependabot / security alerts
- Tickets / issues containing secrets or sensitive information

### Controls
- Gitleaks / TruffleHog scans
- Permission policies (GitHub org rules, GitLab)
- Agents that analyze workflows and propose hardening
- Ticket monitoring for leaks

## Permanent autonomous mode

The agents run continuously:
- Scheduled scans
- CVE fetch + web / forum / docs research
- Learning (RL + feedback)
- New policy proposals
- Knowledge base updates
- No questions on non-destructive actions

## Additional skills

- Kubernetes manifest analysis
- GitHub Actions / GitLab CI workflow parsing
- Secret detection in tickets
- Targeted web research (CVE, blogs, forums)
- Kyverno / Gatekeeper policy generation
- Continuous improvement loop

Nothing is left aside. The agents learn permanently and search the net for what they need to improve.
