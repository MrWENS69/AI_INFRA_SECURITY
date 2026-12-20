"""AI Cloud Security Platform.

Core pieces:
- ``aisec.models``       common Finding model shared by every scanner and agent
- ``aisec.ingest``       parsers for Prowler, Semgrep, Trivy, Snyk and SARIF output
- ``aisec.kb``           SQLite knowledge base (findings history, runs, approvals, audit trail)
- ``aisec.agents``       triage, drift, remediation, reporting, notification agents
- ``aisec.orchestrator`` the autonomous loop with human-in-the-loop gates
- ``aisec.fuzz``         lab-only fuzzers: LLM applications/agents and HTTP APIs
"""

__version__ = "0.1.0"
