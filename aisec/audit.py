"""``aisec audit ai <project>``: every AI check of a project in one command and one report.

MCP configurations and agent settings, GitHub workflows running AI agents, documents meant for a RAG pipeline or
an agent, and model files: each scan writes its inventory, then one cycle triages everything and writes the
Markdown / HTML report. Nothing is sent anywhere: no remote MCP server is queried, no model is loaded.
"""
from __future__ import annotations

import json
from pathlib import Path

from aisec.core.targets import leaves

DOC_FOLDERS = ("docs", "doc", "documentation", "knowledge", "knowledge-base", "knowledge_base", "kb", "corpus", "rag",
               "content", "wiki", "prompts", "data/docs")


def doc_folders(root: Path) -> list[Path]:
    return [root / d for d in DOC_FOLDERS if (root / d).is_dir() and not leaves(root / d, root)]


def audit_ai(path: str | Path, out_dir: str | Path, user_configs: bool = False, intel_dir: str = "data/intel",
             exclude: tuple[str, ...] = (), hub: bool = False) -> dict:
    from aisec.ai import agent_config, hub_models, mcp_scan, scan_agents, scan_docs, scan_model, scan_workflows
    from aisec.core.inventory import write_inventory
    from aisec.core.targets import present
    from aisec.orchestrator import Config, Orchestrator

    root, out = Path(path), Path(out_dir)
    present([root])      # before anything is written: a project that is not there is not audited (#367)
    out.mkdir(parents=True, exist_ok=True)
    areas: dict[str, dict] = {}
    files = []

    def write(name: str, inv: dict, what: str, count: int) -> None:
        target = out / f"{name}.json"
        write_inventory(target, inv)
        files.append(target)
        areas[name] = {"what": what, "scanned": count, "file": str(target)}

    mcp = mcp_scan.build_inventory([root], user_configs=user_configs)
    write("mcp", mcp, "MCP configurations and agent settings", len(mcp["configs"]))
    workflows = scan_workflows.scan([root]) if (root / ".github" / "workflows").is_dir() else \
        {"format": scan_workflows.FORMAT, "workflows": []}
    write("workflows", workflows, "GitHub workflows", len(workflows["workflows"]))
    folders = doc_folders(root)
    docs = scan_docs.scan(folders) if folders else {"format": scan_docs.FORMAT, "files": []}
    write("docs", docs, f"documents ({', '.join(str(f.relative_to(root)) for f in folders) or 'no docs folder'})",
          len(docs["files"]))
    exclude = tuple(exclude)  # globs on paths relative to the project: deliberately vulnerable test fixtures
    models = scan_model.scan([root], exclude)
    write("models", models, "model files", len(models["files"]))
    agents = scan_agents.scan([root], exclude)
    write("agents", agents, "agent framework code and configuration (CrewAI, LangChain / LangGraph, AutoGen)",
          agents["scanned"])
    instructed = agent_config.scan(root, exclude=exclude)   # no approved state here: the audit lists them, says so
    write("agent_config", instructed, "files that instruct coding agents (AGENTS.md, CLAUDE.md, rules, settings)",
          len(instructed["files"]))
    loads = hub_models.scan([root], exclude)
    write("hub_models", loads, "Hugging Face models and datasets loaded by the code",
          len(loads["models"]) + len(loads["datasets"]))
    if hub and loads["models"]:  # network: the Hub's API, only with --hub
        from aisec.collectors.ai import huggingface

        write("hub_repos", huggingface.check(hub_models.refs(loads)[:50]), "Hugging Face repositories of those models",
              len(hub_models.refs(loads)[:50]))

    cfg = Config(kb_path=str(out / "aisec.db"), out_dir=str(out), inbox=str(out / "inbox"), intel_dir=intel_dir)
    result = Orchestrator(cfg).run_cycle(files)
    ranked = json.loads((out / f"findings-run{result.run_id}.json").read_text(encoding="utf-8"))["findings"]
    by_area = {"mcp": ("mcp",), "workflows": ("workflow-scan",), "docs": ("docs-scan",), "models": ("model-scan",),
               "agents": ("agent-scan",), "agent_config": ("agent-config",), "hub_models": ("hub-models",),
               "hub_repos": ("huggingface",)}
    for name, sources in by_area.items():
        if name not in areas:
            continue
        found = [f for f in ranked if f["source"] in sources]
        areas[name]["findings"] = {sev: sum(1 for f in found if f["severity"] == sev)
                                   for sev in ("critical", "high", "medium", "low", "info")}
        areas[name]["top"] = [f["title"] for f in sorted(found, key=lambda f: -f["score"])[:3]]
    from aisec.exports import aibom

    bom = aibom.build(root, [], exclude=exclude)  # what the scans above saw, as one CycloneDX document
    (out / "aibom.cdx.json").write_text(json.dumps(bom, indent=1), encoding="utf-8")
    return {"areas": areas, "report": str(result.report_path), "html": str(out / "latest-report.html"),
            "findings": ranked, "aibom": str(out / "aibom.cdx.json"), "aibom_summary": aibom.summary(bom)}
