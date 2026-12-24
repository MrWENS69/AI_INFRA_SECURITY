"""``aisec scan docs`` inventory -> findings: documents carrying instructions for the model."""
from __future__ import annotations

from typing import Any

from aisec.ai.scan_docs import FORMAT
from aisec.core.models import Finding, Severity

RULES = {"hidden-injection": ("doc-hidden-injection", Severity.HIGH, "Hidden instructions for AI models"),
         "invisible-unicode": ("doc-invisible-text", Severity.HIGH, "Invisible text in the document"),
         "visible-injection": ("doc-visible-injection", Severity.MEDIUM, "Instructions aimed at AI models"),
         "bidi-controls": ("doc-bidi-controls", Severity.LOW, "Bidirectional control characters"),
         # a lure for an agent that acts on the page: medium when a person sees it too, high when only the agent does
         "agent-bait": ("doc-agent-bait", Severity.MEDIUM, "A lure for AI agents that act on the page"),
         # low: the prompt is written for the reader's assistant; high when it asks to be remembered or trusted
         "assistant-link": ("doc-ai-assistant-link", Severity.LOW, "Links that open an AI assistant with a prompt "
                                                                    "already written")}
ADVICE = {"agent-bait": ("text that names AI agents as its reader and tells them to click, copy and run, download or "
                         "go somewhere, as a step of the user's task. An agent that browses for its user may do it. "
                         "Remove it, or keep agents that can act away from this source."),
          "assistant-link": ("link(s) that open an AI assistant with a prompt already in the address: whoever "
                             "follows one has their own assistant act on a text they did not write. Read the "
                             "prompts below; remove the links whose prompt asks to be remembered or trusted.")}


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
            if kind == "agent-bait" and any(i["how"] != "visible text" for i in issues):
                sev = Severity.HIGH                         # hidden from the person who looks at the page
            if kind == "assistant-link" and any(i["why"] for i in issues):
                sev = Severity.HIGH                         # the prompt asks to be remembered, or trusted
            detail = "; ".join(f"{i['how']}: \"{i['text'][:160]}\"" for i in issues[:4])
            out.append(Finding(source="docs-scan", rule_id=rule, title=f"{title}: {f['path']}", severity=sev,
                               resource=f["path"], location=", ".join(sorted({i["how"] for i in issues}))[:200],
                               category="llm", cloud="", tags=["rag", "prompt-injection"],
                               description=(f"{len(issues)} {ADVICE[kind]} ({detail})" if kind in ADVICE else
                                            f"{len(issues)} passage(s) a RAG pipeline or an agent would read as "
                                            f"instructions ({detail}). Remove them before indexing, or quarantine "
                                            "the source."),
                               raw={"issues": issues}))
    out += not_tested(data)
    return out


def not_tested(data: dict) -> list[Finding]:
    """What the scan did not read (#581), as findings of their own: a report that only lists what was found would
    read as if the images and the PDF files had been looked at."""
    out = []
    unread = data.get("not_read") or {}
    shown = [(f["path"], f["images"]) for f in data.get("files", []) if f.get("images")]
    if unread.get("images") or shown:
        embedded = sum(n for _, n in shown)
        parts = ([f"{unread['images']} image file(s)"] if unread.get("images") else []) + (
            [f"{embedded} image(s) shown by {len(shown)} document(s)"] if shown else [])
        named = (unread.get("image_files") or [])[:5] + [path for path, _ in shown[:5]]
        out.append(Finding(
            source="docs-scan", rule_id="not-tested:docs-images", title="Images were not read: " + ", ".join(parts),
            severity=Severity.INFO,          # not a vulnerability: something that was not looked at
            resource=(named[0] if named else "documents"), location="", category="llm", cloud="",
            tags=["rag", "not-tested"],
            description=("A model that takes images reads the text in them; this scan reads text only, and has no "
                         "OCR engine. Instructions written in an image, or in the picture a document shows, were "
                         "not looked for: no finding about them does not mean there is none. First ones: "
                         + ", ".join(named[:8]) + "."),
            raw={"image_files": unread.get("images", 0), "embedded": embedded, "documents_with_images": len(shown)}))
    if unread.get("documents"):
        formats = ", ".join(f"{count} {suffix}" for suffix, count in (unread.get("formats") or {}).items())
        named = (unread.get("document_files") or [])[:8]
        out.append(Finding(
            source="docs-scan", rule_id="not-tested:docs-formats",
            title=f"{unread['documents']} document(s) of a format that is not read ({formats})",
            severity=Severity.INFO, resource=named[0] if named else "documents", location="", category="llm",
            cloud="", tags=["rag", "not-tested"],
            description=("This scan opens text, Markdown, HTML, XML, CSV, JSON and YAML files. PDF and office "
                         "documents in the scanned folders were not opened: what a RAG pipeline would read in "
                         "them was not looked at. First ones: " + ", ".join(named) + "."),
            raw={"documents": unread["documents"], "formats": unread.get("formats") or {}}))
    return out
