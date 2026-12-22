"""Scheduled runs of the AI scanners of ``aisec.ai`` (the same scans as ``aisec scan mcp|docs|workflows|model``)."""
from __future__ import annotations

import json
from pathlib import Path

from aisec.ai import mcp_scan, scan_docs, scan_model, scan_workflows
from aisec.collectors.base import SCOPE_KEYS, Context, as_list, last_output, register
from aisec.core.inventory import write_inventory
from aisec.core.scope import check_target


@register("scan-mcp", keys=SCOPE_KEYS | {"paths", "path", "tools", "fetch_remote", "user_configs"})
def scheduled_mcp(spec: dict, ctx: Context) -> Path:
    """``scan-mcp``: MCP configurations and tool lists; descriptions that changed since the last run are reported.
    Remote servers (``urls``) go through the scope guard before anything is read."""
    previous = last_output(ctx.kb, ctx.name)
    baseline = json.loads(previous.read_text()) if previous else None
    allowed = tuple(ctx.scope) + tuple(as_list(spec.get("scope")))
    authorized = bool(spec.get("authorized"))
    for url in as_list(spec.get("urls") or spec.get("url")):  # refuse before reading anything
        check_target(url, allowed, authorized)
    inv = mcp_scan.build_inventory(as_list(spec.get("paths") or spec.get("path")), as_list(spec.get("tools")),
                                   as_list(spec.get("urls") or spec.get("url")), None,
                                   bool(spec.get("fetch_remote")), allowed, authorized,
                                   bool(spec.get("user_configs")), baseline)
    if inv["errors"]:
        # a server whose tools could not be read: writing what was read of the others would let the findings of
        # that server, from an earlier run, be marked as resolved (#367)
        raise RuntimeError("; ".join(f"{e['server']}: {e['error']}" for e in inv["errors"])[:600])
    write_inventory(ctx.out, inv)
    return ctx.out


def _paths(spec: dict) -> list:
    return as_list(spec.get("paths") or spec.get("path"))


@register("scan-docs", keys={"paths", "path"})
def scheduled_docs(spec: dict, ctx: Context) -> Path:
    """``scan-docs``: hidden prompt injections in documents meant for a RAG pipeline or an agent."""
    ctx.out.write_text(json.dumps(scan_docs.scan(_paths(spec))))
    return ctx.out


@register("scan-workflows", keys={"paths", "path"})
def scheduled_workflows(spec: dict, ctx: Context) -> Path:
    """``scan-workflows``: AI agents in GitHub Actions workflows that untrusted people can trigger."""
    ctx.out.write_text(json.dumps(scan_workflows.scan(_paths(spec))))
    return ctx.out


@register("scan-model", keys={"paths", "path"})
def scheduled_model(spec: dict, ctx: Context) -> Path:
    """``scan-model``: model files that would run code when loaded (never loaded)."""
    ctx.out.write_text(json.dumps(scan_model.scan(_paths(spec))))
    return ctx.out
