"""Deliberately vulnerable lab targets used to validate the fuzzers (never expose them).

- ``vuln_llm_app``: simulated LLM support agent with tools (naive blocklist, leaky prompt,
  unrestricted tools). ``--hardened`` turns on the defenses the remediation catalog recommends.
- ``vuln_api``: small HTTP API with SQL injection, path traversal, reflected XSS, SSTI,
  verbose errors and SSRF - all simulated or sandboxed in memory.
"""
