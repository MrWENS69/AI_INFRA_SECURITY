# Reports

Reports are generated automatically by the platform.

## Sources

- **Prowler**: HTML + JSON (OCSF) per scan.
- **Cloud Custodian**: structured output of the policies (what was touched, which actions).
- **PentAGI** (later): autonomous pentest reports with PoC.

## Target format

1. Raw report (JSON / HTML) archived.
2. Executive summary (Markdown or PDF):
   - Posture score
   - Top critical findings
   - Actions already taken by Custodian
   - Priority recommendations
3. Share the HTML report for human review.

## Generation

A script (or an AI agent) can:
- Read the Prowler JSON
- Produce a clear summary
- Propose Custodian policies for recurring findings

To be implemented in `reports/generate.py` or via an agent.
