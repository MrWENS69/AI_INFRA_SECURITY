# Agent Orchestration

How the AI agents collaborate and are coordinated in the platform.

## Orchestration Model

A central coordinator (or the Continuous Improvement Agent) drives a permanent loop:

1. **Trigger**
   - Scheduled scan
   - New CVE or web finding
   - Manual request
   - Drift detection

2. **Recon Agent**
   - Updates the asset and attack surface inventory

3. **Vulnerability Agent**
   - Ingests Prowler, fuzzing and custom check results
   - Prioritizes by real exploitability

4. **Research Agent**
   - Enriches with latest CVEs, blogs, forums and docs
   - Suggests new techniques or checks

5. **Remediation Agent**
   - Generates concrete policies, configs and explanations
   - Flags destructive actions

6. **Validation Agent** (lab only)
   - Confirms exploitability when needed

7. **Reporting Agent**
   - Produces reports and Slack updates

8. **Continuous Improvement Agent**
   - Updates knowledge base
   - Feeds RL signals
   - Proposes new skills or code changes

## Coordination Mechanisms

- Shared knowledge base (findings, catalog, policies, past actions)
- Structured JSON messages between agents
- State machine or graph-based workflow (LangGraph-style or custom)
- Event bus or simple queue for async steps
- Human-in-the-loop gates for high-impact actions

## Framework Options

- Custom Python orchestrator (lightweight, full control)
- LangGraph
- CrewAI
- AutoGen
- Temporal or simple cron + scripts for scheduling

## Principles

- Non-destructive actions run autonomously
- Destructive or high-impact actions require explicit approval
- Full audit trail of every agent decision
- Self-hosted where possible
- Continuous learning from outcomes

## Next Implementation Steps

- Define the shared message schema
- Implement a minimal coordinator loop
- Connect existing prompts and scripts
- Add Slack and e-mail output nodes
- Integrate RL reward collection

Orchestration turns individual agents into a coherent, always-on security system.

## Implementation status

The minimal coordinator loop exists: `aisec/orchestrator.py` (custom Python orchestrator, no framework).
Shared message schema = `aisec.core.models.Finding` / `Assessment` / `Proposal`; shared knowledge base and audit
trail = SQLite (`aisec/core/kb.py`); human-in-the-loop gate = `aisec approvals`; Slack output = `NotifyAgent`.
Run once with `uv run aisec run`, or always-on with `uv run aisec watch` (see `docs/GETTING-STARTED.md`).
