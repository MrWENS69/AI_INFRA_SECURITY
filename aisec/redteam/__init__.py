"""Lab-only red team: fuzzers for LLM applications and agents (``aisec.redteam.llm``) and HTTP APIs
(``aisec.redteam.api``), bridges to garak, promptfoo and PyRIT, deliberately vulnerable lab targets, the platform
self-test, the model bench and the guard evaluation. Every network target goes through
``aisec.core.scope.check_target``. Nothing outside ``redteam`` (except the CLI) imports it."""
