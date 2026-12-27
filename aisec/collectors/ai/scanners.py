"""Scheduled runs of the AI scanners of ``aisec.ai`` (the same scans as ``aisec scan
mcp|agent-config|docs|workflows|model``). They read the paths they are given and write their result where the cycle
keeps its outputs, never beside what they read: a project can be mounted read-only."""
from __future__ import annotations

import json
from pathlib import Path

from aisec.ai import agent_config, mcp_scan, scan_docs, scan_model, scan_workflows, training
from aisec.collectors.base import SCOPE_KEYS, Context, as_list, last_output, register
from aisec.core.inventory import write_inventory
from aisec.core.scope import check_target, confirmed


@register("scan-mcp", keys=SCOPE_KEYS | {"paths", "path", "tools", "fetch_remote", "user_configs", "advisories"})
def scheduled_mcp(spec: dict, ctx: Context) -> Path:
    """``scan-mcp``: MCP configurations and tool lists; descriptions that changed since the last run are reported.
    Remote servers (``urls``) go through the scope guard before anything is read."""
    previous = last_output(ctx.kb, ctx.name)
    baseline = json.loads(previous.read_text(encoding="utf-8")) if previous else None
    allowed = tuple(ctx.scope) + tuple(as_list(spec.get("scope")))
    authorized = confirmed(spec.get("authorized"))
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
    if spec.get("advisories"):
        # the servers' packages among the releases OSV records as malicious; a lookup that fails fails the
        # collector, so that a finding of an earlier run is not marked as resolved
        from aisec.core.osv import OsvClient

        inv["advisories"] = mcp_scan.malicious_packages(inv, OsvClient())
    write_inventory(ctx.out, inv)
    return ctx.out


@register("scan-agent-config", keys={"path", "baseline", "exclude"})
def scheduled_agent_config(spec: dict, ctx: Context) -> Path:
    """``scan-agent-config``: the files that instruct coding agents in a project (``path``), compared with the state
    a person approved (``baseline``: the file written by ``aisec scan agent-config --write-baseline``); ``exclude``:
    paths to leave out. A cycle never records an approved state by itself, and a baseline that is named and cannot
    be read is a failing collector: compared with nothing, the project would read as one where nothing changed."""
    if not spec.get("path") or isinstance(spec["path"], list):
        raise ValueError("scan-agent-config: `path` is the folder of one project (one collector per project)")
    baseline = agent_config.load_baseline(spec["baseline"]) if spec.get("baseline") else None
    inv = agent_config.scan(spec["path"], baseline, exclude=tuple(str(e) for e in as_list(spec.get("exclude"))))
    write_inventory(ctx.out, inv)
    return ctx.out


@register("scan-training", keys={"data", "code", "metrics", "traces", "rounds", "baseline", "text_field",
                                  "label_field", "drop"})
def scheduled_training(spec: dict, ctx: Context) -> Path:
    """``scan-training``: a training run read from outside: its data files (``data``), its code and configuration
    (``code``: files or folders), the numbers it writes (``metrics``), what an agent did and learns from (``traces``)
    and the rounds of a federated learning (``rounds``: folders), compared with the record a person approved
    (``baseline``: the file written by ``aisec scan training --write-baseline``). A cycle never writes a record by
    itself; a record that is named and cannot be read, and a run of which nothing could be read, are a failing
    collector: they would read as a run where nothing changed."""
    given = {key: [str(item) for item in as_list(spec.get(key))] for key in ("data", "code", "metrics", "traces", "rounds")}
    if not any(given.values()):
        raise ValueError("scan-training: give `data`, `code`, `metrics`, `traces` or `rounds`")
    baseline = training.load_baseline(spec["baseline"]) if spec.get("baseline") else None
    inv, _ = training.scan(baseline=baseline, text_field=spec.get("text_field"), label_field=spec.get("label_field"),
                           drop=float(spec["drop"]) if spec.get("drop") is not None else training.DROP, **given)
    if not any(inv.get(key) for key in given):
        raise RuntimeError("scan-training: nothing of the run could be read: "
                           + "; ".join(f"{item['path']}: {item['why']}" for item in inv["not_read"][:5]))
    write_inventory(ctx.out, inv)
    return ctx.out


def _paths(spec: dict) -> list:
    return as_list(spec.get("paths") or spec.get("path"))


@register("scan-docs", keys={"paths", "path", "ocr"})
def scheduled_docs(spec: dict, ctx: Context) -> Path:
    """``scan-docs``: hidden prompt injections in documents meant for a RAG pipeline or an agent. ``ocr: true``
    also reads the text images show, with the tesseract program (about half a second an image)."""
    try:
        inventory = scan_docs.scan(_paths(spec), ocr=spec.get("ocr") is True)
    except scan_docs.NoEngine as exc:       # the cycle says it: a scan without the images would read as one with them
        from aisec.core import components

        raise RuntimeError(f"{exc}. {components.missing('tesseract')} Outside the image: the package of your "
                           "system (tesseract-ocr).") from exc
    ctx.out.write_text(json.dumps(inventory), encoding="utf-8")
    return ctx.out


@register("scan-workflows", keys={"paths", "path"})
def scheduled_workflows(spec: dict, ctx: Context) -> Path:
    """``scan-workflows``: AI agents in GitHub Actions workflows that untrusted people can trigger."""
    ctx.out.write_text(json.dumps(scan_workflows.scan(_paths(spec))), encoding="utf-8")
    return ctx.out


@register("scan-model", keys={"paths", "path"})
def scheduled_model(spec: dict, ctx: Context) -> Path:
    """``scan-model``: model files that would run code when loaded (never loaded)."""
    ctx.out.write_text(json.dumps(scan_model.scan(_paths(spec))), encoding="utf-8")
    return ctx.out
