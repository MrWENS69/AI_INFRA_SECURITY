# Permanent autonomous loop

The agents run continuously without questions on non-destructive actions.

## Cycle

1. **Scan / Recon**
   - Prowler, K8s scanners, Gitleaks, etc.
2. **Analysis**
   - Prioritization by exploitability
   - Mapping to attack paths
3. **Web research**
   - CVE feeds
   - Forums, blogs, docs (Stack Overflow, Reddit r/netsec, vendor docs, GitHub issues)
   - New techniques and remediations
4. **Learning**
   - Knowledge base update
   - RL / feedback on past actions
   - Catalog enrichment
5. **Proposal**
   - New policies
   - Checks
   - Improvements
6. **Verification**
   - Dry-run
   - Re-scan
7. **Improvement**
   - Integration of the best practices found
   - Collaboration with Claude Code / other AIs

## Principles

- Always-on
- Self-hosted
- Secure and targeted web research
- Human validation only on destructive or high-impact actions
- Evidence and history

The agents learn permanently and search the net for everything they need to get better.
