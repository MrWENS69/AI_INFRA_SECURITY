# Dashboards

Dashboards are useful for visibility, but we prefer modern, lightweight and self-hosted options that fit the AI-augmented platform better than a traditional Grafana stack.

## Why Not Default to Grafana

- Heavy operational overhead (Prometheus + Grafana + exporters)
- Often overkill for security findings and agent outputs
- Less natural integration with Markdown reports and agent-generated content
- Can become a maintenance burden

## Recommended Alternatives

### 1. Custom Web Dashboard (preferred)
- Lightweight (FastAPI + HTMX or simple React/Vue)
- Directly consumes Prowler JSON, agent outputs and the knowledge base
- Real-time updates via WebSocket or polling
- Embedded explanations and remediation proposals from agents
- Self-hosted, no extra stack

### 2. A wiki page as living dashboard
- Agents push structured summaries and status
- Easy for stakeholders
- Linked to GitHub

### 3. Metabase or Superset (if SQL-heavy)
- Good for historical trend analysis
- Lighter than full Grafana in some setups
- Still self-hosted

### 4. Simple Static + Live Reports
- Generated Markdown/HTML reports
- Served by a minimal web server
- Agents regenerate on each scan

## Proposed Direction

Build a small custom dashboard that:
- Shows current critical/high findings
- Displays drift over time
- Embeds agent explanations and proposed policies
- Links to full reports and Slack threads
- Runs in the same Docker Compose lab

This keeps everything self-hosted, AI-native and low-maintenance.

Grafana remains an option for pure metrics, but it is not the default for security findings and agent workflows.
