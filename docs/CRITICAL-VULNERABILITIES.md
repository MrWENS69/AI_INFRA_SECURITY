# Critical Vulnerabilities Analysis

Process for identifying, prioritizing and handling critical vulnerabilities.

## Sources

- Prowler (cloud misconfigurations)
- Semgrep (code patterns)
- Snyk (dependencies)
- Trivy (images, IaC, filesystem)
- CVE feeds (NVD, vendor, OSV)
- Agent research (new techniques)

## What Makes a Finding Critical

- Public exposure of sensitive data or management interfaces
- Privilege escalation path that is easily exploitable
- Known exploited vulnerability (KEV) present in the environment
- Remote code execution with low complexity
- Missing authentication on critical services
- Secrets exposed in public repositories or images

## Analysis Steps

1. **Normalize** all tool outputs into a common finding format
2. **Enrich** with:
   - Exploit availability
   - Attack path context
   - Asset criticality
   - Whether it is actively exploited in the wild
3. **Prioritize** using real exploitability over pure CVSS
4. **Explain** the risk and impact clearly
5. **Propose** concrete remediation (policy, code change, config)
6. **Validate** in lab when needed
7. **Track** until verified closed

## Agent Responsibilities

- Vulnerability Agent: prioritization and enrichment
- Research Agent: checks for active exploitation and new PoCs
- Remediation Agent: generates fixes and policies
- Reporting Agent: produces critical-only summaries for Slack and e-mail

## Output

Every critical finding includes:
- Clear description
- Affected resources
- Exploitability assessment
- Proposed fix
- Verification method
- Owner and due date

Critical vulnerabilities are treated as immediate priority and drive the autonomous remediation loop.
