"""Bridges to external LLM red-teaming tools (garak, promptfoo).

They run as external CLIs (garak through ``uvx``/``uv tool``, promptfoo through ``npx``),
against targets checked by ``aisec.core.scope``; their reports are parsed by
``aisec.ingest.garak`` / ``aisec.ingest.promptfoo`` into ``Finding`` objects.
"""
