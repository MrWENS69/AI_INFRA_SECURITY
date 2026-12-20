# Agents that update themselves from the web and learn

Goal: agents that stay up to date on vulnerabilities and know how to learn from the config and from new threats.

## Web learning sources

- CVE feeds (NVD, vendor advisories)
- Cloud provider security bulletins (AWS, Azure, GCP)
- Kubernetes / container vulnerability databases
- AI-specific threat reports (LLM Jacking, agent abuse, etc.)
- Security blogs and research (Mandiant, Google Threat Intelligence, etc.)
- GitHub security advisories
- OWASP, CIS benchmarks updates

## Update mechanisms

1. **Periodic fetch**
   - Cron / scheduled jobs that pull the feeds
   - Parsing and normalization of vulnerabilities

2. **Catalog enrichment**
   - Automatic addition of new vulnerabilities to `docs/VULNERABILITY-CATALOG.md` or a database
   - Mapping to existing Prowler checks / Custodian policies

3. **Learning the config**
   - Continuous construction and update of the resource graph
   - Detection of drift and abnormal patterns
   - Memory of findings and fixes

4. **Improvement agents**
   - Propose new checks or policies based on the new vulnerabilities
   - Collaborate with Claude Code / other AIs to generate the code
   - Human review before activation

## Key skills

- Secure and targeted web research
- Feed parsing (JSON, RSS, etc.)
- Reasoning about applicability to the environment ("does this concern us?")
- Generating checks / policies from a vulnerability description
- Updating the internal knowledge base

## Principles

- Self-hosted as much as possible
- Human validation on new destructive policies
- Evidence and history of updates
- Prioritization: only vulnerabilities relevant to the system

The agents are not static. They learn from new vulnerabilities on the web and from the real configuration to stay effective over time.
