# Architecture

Full detection → enforcement → validation → reporting → continuous improvement loop.

## Layers

1. **Detection**
   - Prowler continuous scans
   - Custom checks
   - CVE feeds integration

2. **Enforcement**
   - Cloud Custodian policies (event-driven + pull)
   - Kyverno for Kubernetes

3. **Validation**
   - Lab-based verification
   - Agent-driven confirmation of exploitability

4. **Reporting**
   - Structured reports with explanations, impact and proposals
   - Evidence and verification steps

5. **Learning & Improvement**
   - Reinforcement Learning agents
   - Web research and CVE enrichment
   - Continuous policy and check generation

## Agents

- Recon Agent
- Vulnerability Agent
- Remediation Agent
- Reporting Agent
- Research Agent
- Continuous Improvement Agent

All agents are self-hosted where possible and operate in a permanent autonomous loop for non-destructive actions.
