# AI Agents Exploration

Detailed exploration of the multi-agent system powering the platform.

## Agent Roles

### Recon Agent
- Discovers exposed assets, public endpoints, open ports, misconfigured services
- Builds the initial attack surface map
- Tools: cloud APIs, Prowler, external scanners

### Vulnerability Agent
- Analyzes findings from Prowler, custom checks and fuzzing
- Prioritizes by real exploitability (not just CVSS)
- Maps findings to attack paths

### Validation Agent (lab only)
- Confirms whether a finding is actually exploitable
- Runs targeted tests in isolated environment
- Produces proof of concept evidence

### Remediation Agent
- Turns findings into concrete fixes
- Generates Cloud Custodian policies, Kyverno rules, CLI commands or config changes
- Explains risk, impact and verification steps
- Flags destructive actions

### Reporting Agent
- Produces executive and technical reports
- Includes explanations, proposed fixes and verification methods
- Formats for Slack, e-mail or Markdown

### Research Agent
- Continuously searches the web, CVE feeds, forums, blogs and documentation
- Identifies new techniques, tools and vulnerabilities relevant to the environment
- Proposes new checks, policies or skills

### Continuous Improvement Agent
- Maintains the knowledge base and vulnerability catalog
- Works with coding AIs (Claude Code, etc.) to implement improvements
- Drives the reinforcement learning loop

## Collaboration Model

Agents share context through a common knowledge base and structured outputs.
A coordinator (or the Continuous Improvement Agent) orchestrates the loop:

Scan → Analyze → Research → Propose → Validate (lab) → Report → Learn

## Skills and Tools

- Parsing of security tool outputs
- Policy-as-code generation
- Attack path reasoning
- Web research and CVE processing
- Fuzzing (mutation, model-based, LLM-based)
- Reinforcement learning
- Report generation
- Slack and e-mail integration

## Operating Principles

- Self-hosted where possible
- Isolated lab for any potentially destructive action
- Full evidence and audit trail
- Human validation only for high-impact or destructive changes
- Continuous learning from results and external sources

## Next Exploration Areas

- Multi-agent orchestration frameworks (LangGraph, CrewAI, AutoGen, custom)
- Local model support (Ollama)
- Memory and long-term knowledge base
- Reward design for the RL loop
- Safe tool-calling boundaries

The agents are the core of the platform. They turn raw findings into explained, prioritized and actionable security improvements.
