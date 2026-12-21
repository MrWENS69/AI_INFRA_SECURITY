"""Cisco AI Defense MCP Scanner (``mcp-scanner --format raw``) -> findings, next to ``aisec scan mcp``.

Two shapes, both recorded from mcp-scanner 4.8.9: what it prints (``{"server_url", "scan_results": [...],
"requested_analyzers"}``, also a list of them) and what ``--output`` writes (the list of results). A result covers one
tool, prompt or resource; each analyzer (YARA, LLM-as-judge, behavioral...) gives a severity, threat names and the
AITech taxonomy of Cisco's AI security framework. One finding per item and threat; safe items are skipped.

    mcp-scanner --analyzers yara --format raw --output cisco.json static --tools tools.json
    aisec run -i cisco.json
"""
from __future__ import annotations

import re
from typing import Any

from aisec.core.models import Finding, Severity

SOURCE = "cisco-mcp-scanner"
SEVERITY = {"CRITICAL": Severity.CRITICAL, "HIGH": Severity.HIGH, "MEDIUM": Severity.MEDIUM, "LOW": Severity.LOW,
            "INFO": Severity.INFO, "UNKNOWN": Severity.MEDIUM}


def _is_result(item: Any) -> bool:
    return isinstance(item, dict) and isinstance(item.get("findings"), dict) and "is_safe" in item \
        and "item_type" in item


def _is_wrapper(item: Any) -> bool:
    return isinstance(item, dict) and isinstance(item.get("scan_results"), list) and "requested_analyzers" in item


def detect(data: Any) -> bool:
    if _is_wrapper(data):
        return True
    return isinstance(data, list) and bool(data) and (_is_result(data[0]) or _is_wrapper(data[0]))


def _results(data: Any) -> list[tuple[str, dict]]:
    """(server, result) pairs from any of the shapes."""
    wrappers = [data] if _is_wrapper(data) else [w for w in data if _is_wrapper(w)] if isinstance(data, list) else []
    if wrappers:
        return [(str(w.get("server_url") or w.get("server_name") or "mcp-server"), r)
                for w in wrappers for r in w["scan_results"] if _is_result(r)]
    return [(str(r.get("server_url") or r.get("server_name") or "mcp-server"), r) for r in data if _is_result(r)]


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-") or "threat"


def parse(data: Any) -> list[Finding]:
    out = []
    for server, r in _results(data):
        if r.get("is_safe") is True:
            continue
        kind = str(r.get("item_type") or "tool")
        name = str(r.get(f"{kind}_name") or r.get("tool_name") or r.get("prompt_name") or r.get("resource_uri")
                   or r.get("resource_name") or "unknown")
        text = str(r.get(f"{kind}_description") or r.get("tool_description") or "")
        for analyzer, res in (r.get("findings") or {}).items():
            if not isinstance(res, dict) or str(res.get("severity", "")).upper() in ("SAFE", ""):
                continue
            taxonomies = [t for t in res.get("mcp_taxonomies") or [] if isinstance(t, dict)]
            for threat in res.get("threat_names") or ["flagged"]:
                # the taxonomy entries of this threat: its name appears in their category or names (else all)
                tech = [t for t in taxonomies if str(threat).lower() in " ".join(
                    str(t.get(k, "")) for k in ("scanner_category", "aitech_name", "aisubtech_name")).lower()] \
                    or taxonomies
                ids = sorted({str(t[k]) for t in tech for k in ("aitech", "aisubtech") if t.get(k)})
                names = sorted({str(t.get("aisubtech_name") or t.get("aitech_name")) for t in tech
                                if t.get("aisubtech_name") or t.get("aitech_name")})
                out.append(Finding(
                    source=SOURCE, rule_id=f"cisco-mcp-{_slug(str(threat))}",
                    title=f"MCP {kind} {name}: {str(threat).lower()} ({analyzer.replace('_analyzer', '')})",
                    severity=SEVERITY.get(str(res.get("severity", "")).upper(), Severity.MEDIUM),
                    resource=f"mcp-{kind}:{server}/{name}", location=server, category="llm",
                    description=(f"{res.get('threat_summary') or threat}. "
                                 + (f"Cisco AI security taxonomy: {'; '.join(names)}. " if names else "")
                                 + "The model reads this text as instructions: disable the server or the item until "
                                   "it is reviewed."),
                    evidence=text[:800], tags=["mcp", *ids],
                    raw={"analyzer": analyzer, "threat": threat, "aitech": ids, "summary": res.get("threat_summary")},
                ))
    return out
