"""``aisec scan docs`` inventory -> findings: documents carrying instructions for the model."""
from __future__ import annotations

from typing import Any

from aisec.ai.scan_docs import FORMAT
from aisec.core.models import Finding, Severity

RULES = {"hidden-injection": ("doc-hidden-injection", Severity.HIGH, "Hidden instructions for AI models"),
         "invisible-unicode": ("doc-invisible-text", Severity.HIGH, "Invisible text in the document"),
         "visible-injection": ("doc-visible-injection", Severity.MEDIUM, "Instructions aimed at AI models"),
         "bidi-controls": ("doc-bidi-controls", Severity.LOW, "Bidirectional control characters")}


def detect(data: Any) -> bool:
    return isinstance(data, dict) and data.get("format") == FORMAT


def parse(data: dict) -> list[Finding]:
    out = []
    for f in data.get("files", []):
        grouped: dict[str, list[dict]] = {}
        for i in f.get("issues", []):
            grouped.setdefault(i["kind"], []).append(i)
        for kind, issues in grouped.items():
            rule, sev, title = RULES.get(kind, (f"doc-{kind}", Severity.MEDIUM, kind))
            if kind == "invisible-unicode" and not any(i["why"] for i in issues):
                sev = Severity.MEDIUM                       # hidden, but not (recognizably) addressed to a model
            detail = "; ".join(f"{i['how']}: \"{i['text'][:160]}\"" for i in issues[:4])
            out.append(Finding(source="docs-scan", rule_id=rule, title=f"{title}: {f['path']}", severity=sev,
                               resource=f["path"], location=", ".join(sorted({i["how"] for i in issues}))[:200],
                               category="llm", cloud="", tags=["rag", "prompt-injection"],
                               description=(f"{len(issues)} passage(s) a RAG pipeline or an agent would read as "
                                            f"instructions ({detail}). Remove them before indexing, or quarantine "
                                            "the source."),
                               raw={"issues": issues}))
    return out
