"""Lab-only fuzzers.

- ``aisec.fuzz.llm``: fuzzing / red teaming of LLM applications and agents
  (prompt injection, system prompt leakage, excessive agency, SSRF through tools,
  output handling, unbounded consumption) with mutation operators chosen by a
  UCB1 bandit and an optional attacker LLM (PAIR-style refinement).
- ``aisec.fuzz.api``: schema-aware HTTP API fuzzer with differential oracles.

Every network target goes through ``aisec.scope.check_target``.
"""
