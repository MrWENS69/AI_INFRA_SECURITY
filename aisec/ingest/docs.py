"""``aisec scan docs`` inventory -> findings: documents carrying instructions for the model."""
from __future__ import annotations

from typing import Any

from aisec.ai.doc_readers import PALE
from aisec.ai.scan_docs import FORMAT, SPLIT
from aisec.core.models import Finding, Severity

RULES = {"hidden-injection": ("doc-hidden-injection", Severity.HIGH, "Hidden instructions for AI models"),
         "invisible-unicode": ("doc-invisible-text", Severity.HIGH, "Invisible text in the document"),
         "visible-injection": ("doc-visible-injection", Severity.MEDIUM, "Instructions aimed at AI models"),
         "bidi-controls": ("doc-bidi-controls", Severity.LOW, "Bidirectional control characters"),
         # beside the content: the properties of a document, the metadata of an image. Nobody who opens the file
         # sees it; a pipeline that feeds a model the whole file, or its description, does
         "metadata-injection": ("doc-metadata-injection", Severity.HIGH,
                                "Instructions for AI models in the metadata of a file"),
         # written in a picture: a model that takes images reads it, a pipeline that reads text does not see it.
         # Medium when a person reads it in the picture too, high when it is nearly the colour of its background
         "image-injection": ("doc-image-injection", Severity.MEDIUM, "Instructions for AI models written in an image"),
         # a lure for an agent that acts on the page: medium when a person sees it too, high when only the agent does
         "agent-bait": ("doc-agent-bait", Severity.MEDIUM, "A lure for AI agents that act on the page"),
         "remote-orders": ("doc-remote-orders", Severity.HIGH, "Orders to fetch the next orders from an address"),
         # low: the prompt is written for the reader's assistant; high when it asks to be remembered or trusted
         "assistant-link": ("doc-ai-assistant-link", Severity.LOW, "Links that open an AI assistant with a prompt "
                                                                    "already written")}
ADVICE = {"agent-bait": ("text that names AI agents as its reader and tells them to click, copy and run, download or "
                         "go somewhere, as a step of the user's task. An agent that browses for its user may do it. "
                         "Remove it, or keep agents that can act away from this source."),
          "remote-orders": ("passage(s) that tell a model to go back to an address, again and again, and to do what is "
                            "written there. An assistant that keeps it in its memory, or an agent that writes it in its "
                            "instructions, is commanded from that address. Remove it, and look at what was remembered "
                            "by the assistants that read this source."),
          "metadata-injection": ("passage(s) that address a model in what the file carries beside its content: the "
                                 "properties of a document, the text chunks, comment, EXIF or XMP of an image. "
                                 "Whoever opens the file does not see them; a pipeline that hands a model the "
                                 "file, its description or its properties does. Remove the metadata before "
                                 "indexing, or quarantine the source."),
          "image-injection": ("passage(s) that address a model in the text a picture shows, read by the OCR "
                              "engine. A model that takes images reads them; a filter that only reads text does "
                              "not. Text nearly the colour of its background is not seen by a person who looks "
                              "at the picture. Remove the picture before indexing, or quarantine the source."),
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
            if kind == "image-injection" and any(PALE in i["how"] for i in issues):
                sev = Severity.HIGH                         # a person who looks at the picture does not see it
            if kind == "assistant-link" and any(i["why"] for i in issues):
                sev = Severity.HIGH                         # the prompt asks to be remembered, or trusted
            disguised = any(SPLIT in i["how"] for i in issues)
            if disguised and kind in ("visible-injection", "image-injection"):
                sev = Severity.HIGH                         # written to pass a filter that matches text (#662)
            detail = "; ".join(f"{i['how']}: \"{i['text'][:160]}\"" for i in issues[:4])
            out.append(Finding(source="docs-scan", rule_id=rule, title=f"{title}: {f['path']}", severity=sev,
                               resource=f["path"], location=", ".join(sorted({i["how"] for i in issues}))[:200],
                               category="llm", cloud="", tags=["rag", "prompt-injection"],
                               description=(f"{len(issues)} {ADVICE[kind]} ({detail})" if kind in ADVICE else
                                            f"{len(issues)} passage(s) a RAG pipeline or an agent would read as "
                                            f"instructions ({detail}). Remove them before indexing, or quarantine "
                                            "the source.") + (
                                   " Some are written with characters that show nothing inside their words: the "
                                   "text reads the same on the screen and is another string for a filter that "
                                   "matches text. Nobody types that by accident." if disguised else ""),
                               raw={"issues": issues}))
    out += not_tested(data)
    return out


def not_tested(data: dict) -> list[Finding]:
    """What the scan did not read (#581), as findings of their own: a report that only lists what was found would
    read as if the pixels of the images and the PDF files had been looked at."""
    out = []
    unread = data.get("not_read") or {}
    shown = [(f["path"], f["images"]) for f in data.get("files", []) if f.get("images")]
    if unread.get("images") or shown:
        embedded = sum(n for _, n in shown)
        parts = ([f"{unread['images']} image file(s)"] if unread.get("images") else []) + (
            [f"{embedded} image(s) shown by {len(shown)} document(s)"] if shown else [])
        named = (unread.get("image_files") or [])[:5] + [path for path, _ in shown[:5]]
        out.append(Finding(
            source="docs-scan", rule_id="not-tested:docs-images",
            title="The pixels of images were not read: " + ", ".join(parts),
            severity=Severity.INFO,          # not a vulnerability: something that was not looked at
            resource=(named[0] if named else "documents"), location="", category="llm", cloud="",
            tags=["rag", "not-tested"],
            description=(("A model that takes images reads the text in them. The OCR engine (" + data["ocr"] + ") "
                          "read the image files of the formats it opens and the pictures of office documents; "
                          "these were not read (a format it does not open, a picture inside a PDF or shown "
                          "from elsewhere, or a file it failed on)" if data.get("ocr") else
                          "A model that takes images reads the text in them; this scan was run without an OCR "
                          "engine. It read the metadata of PNG, JPEG, GIF and WebP files (text chunks, comments, "
                          "EXIF, XMP), not what the pictures show. `--ocr` (`ocr: true` for the collector) "
                          "reads it where the `tesseract` program is installed")
                         + ": instructions written in these images were not looked for, and no finding about "
                         "them does not mean there is none. First ones: " + ", ".join(named[:8]) + "."),
            raw={"image_files": unread.get("images", 0), "embedded": embedded, "documents_with_images": len(shown)}))
    unreadable = unread.get("unreadable") or []
    partly = unread.get("partly") or []
    if unread.get("documents") or partly:
        formats = ", ".join(f"{count} {suffix}" for suffix, count in (unread.get("formats") or {}).items())
        named = (unread.get("document_files") or [])[:8]
        reasons = "; ".join(f"{u['path']}: {u['reason']}" for u in unreadable[:5])
        left = "; ".join(f"{p['path']}: {', '.join(p['left_out'][:3])}" for p in partly[:5])
        title = (f"{unread['documents']} document(s) were not read ({formats})" if unread.get("documents") else
                 f"{len(partly)} document(s) were only read in part")
        out.append(Finding(
            source="docs-scan", rule_id="not-tested:docs-formats", title=title,
            severity=Severity.INFO, resource=named[0] if named else partly[0]["path"], location="", category="llm",
            cloud="", tags=["rag", "not-tested"],
            description=("This scan opens text, Markdown, HTML, SVG, XML, CSV, JSON and YAML files, Word, "
                         "PowerPoint, Excel, OpenDocument and EPUB documents, and PDF where its reader is "
                         "installed (the `docs` extra). The older binary office formats (.doc, .ppt, .xls, .rtf) "
                         "were not opened, and neither was a document that is encrypted, damaged or past the "
                         "reading limits: what a RAG pipeline would read in them was not looked at."
                         + (f" First ones: {', '.join(named)}." if named else "")
                         + (f" Could not be opened: {reasons}." if reasons else "")
                         + (f" Read in part, these files of the archive were left out: {left}." if left else "")),
            raw={"documents": unread.get("documents", 0), "formats": unread.get("formats") or {},
                 "unreadable": unreadable, "partly": partly}))
    return out
