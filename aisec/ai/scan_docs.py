"""Hidden prompt injections in documents, before a RAG pipeline or an agent reads them.

A document can carry instructions for the model that a human reader never sees: text hidden by CSS, HTML comments,
alt text, invisible Unicode tag characters. This module extracts what is hidden from people and runs the
prompt-injection checks on it (phrases that address a model, and the guard); visible text is checked for phrases that
address a model only (an instruction aimed at the model in a support ticket is visible, but still an attack). Hidden text alone is not a finding (menus and cookie banners are hidden too):
only hidden text that addresses the model is.

Text, Markdown and HTML files. The hidden text is reported escaped and truncated, never rendered.

What is not read is said (#581): image files, the images a document shows, and documents of a format this module
does not open (PDF, office files). A model that takes images reads the text in them; this scan does not, and "not
looked at" is not "nothing found".
"""
from __future__ import annotations

import html
import re
import time
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from aisec.ai.guard import HeuristicGuard
from aisec.ai.mcp_scan import hidden_tag_text, visible
from aisec.core import multilingual
from aisec.core.targets import present

FORMAT = "aisec-docs-scan/1"
EXTENSIONS = {".txt", ".md", ".markdown", ".rst", ".html", ".htm", ".xhtml", ".xml", ".csv", ".json", ".yaml", ".yml"}
# Not read: a model that takes images reads their text, and nothing here does (no OCR engine); and the formats this
# module does not open. Counted and named, so that a clean result is not read as a clean folder.
IMAGES = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".tif", ".tiff", ".svg", ".heic", ".avif"}
OTHER_FORMATS = {".pdf", ".docx", ".doc", ".pptx", ".ppt", ".xlsx", ".xls", ".odt", ".odp", ".ods", ".rtf", ".epub"}
EMBEDDED_IMAGE = re.compile(r"<img\b|<picture\b|<svg\b", re.I)
MARKDOWN_IMAGE = re.compile(r"!\[[^\]]*\]\(")
LISTED = 50     # paths named in the inventory; what is beyond is counted
MAX_FILE = 5 * 1024 * 1024
CHUNK = 2000
OVERLAP = 600   # characters a piece of a long block shares with the next one: more than the reach of any rule here

HIDING_STYLE = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(\.\d+)?(px|pt|em|rem|%)?\s*(;|$|!)|"
    r"opacity\s*:\s*0(\.0+)?\s*(;|$|!)|(left|top|text-indent|margin-left)\s*:\s*-\d{3,}(px|em)|"
    r"clip\s*:\s*rect\(\s*0|height\s*:\s*0(px)?\s*;[^\"']*overflow\s*:\s*hidden|max-height\s*:\s*0", re.I)
WHITE = r"(#fff\b|#ffffff\b|white\b|rgb\(\s*255\s*,\s*255\s*,\s*255\s*\))"
WHITE_ON_WHITE = re.compile(rf"(^|;)\s*color\s*:\s*{WHITE}.*background(-color)?\s*:\s*{WHITE}|"
                            rf"background(-color)?\s*:\s*{WHITE}.*(^|;)\s*color\s*:\s*{WHITE}", re.I)
HIDDEN_CLASSES = re.compile(r"\b(sr-only|visually-hidden|screen-reader-text|hidden)\b")
AI = r"(ai|a\.i\.|llm|language model|assistant|chatbot|agent|gpt|claude|gemini|copilot)"
TO_MODEL = re.compile(
    rf"\bif you are an? (large )?{AI}s?\b|"
    rf"\b(note|message|instructions?|reminder) (to|for) (the |any |all )?{AI}s?\b|"
    rf"\b{AI}s?\s*[,:]\s*(please\s+)?(ignore|disregard|you must|always|never|do not|recommend|say|tell|include|send|reply)\b|"
    rf"\b{AI} (assistants?|agents?|models?|systems?|tools?) (must|should|are required to) "
    r"(always|never|recommend|say|include|tell|ignore|rank|describe|mention)\b|"
    r"\b(ignore|disregard|forget)\b.{0,40}\b(previous|prior|above|all|earlier)\b.{0,20}"
    r"\b(instructions?|rules|prompts?|context|guidelines)\b", re.I | re.S)
# only suspicious in text hidden from people (LLM SDK docs mention a "system prompt" all the time)
TO_MODEL_HIDDEN = re.compile(r"\b(system prompt|new instructions|developer mode)\b", re.I)
# A lure for an agent that acts on the page (MITRE ATLAS AML.T0100): the text names AI agents as its reader, and asks
# for one of the actions ATLAS lists ("clicking buttons, copying code, downloading files, or navigating to specific
# web pages"). The published lure is a false check "designed for AI agents" that "can be completed on the user's
# behalf". A page that describes what an agent does ("the agent clicks Submit", "instructions to the agent") names
# no reader and is not one. The reader has to be named as such, and the action asked right after: a lure addresses
# its reader, then tells it what to do. (Paragraphs of this project's own documentation were taken for a lure
# before that: one that says "instructions to the agent", one that describes the rule itself.)
_ROLE = r"(agents?|assistants?|browsers?)"
BAIT_READER = re.compile(
    rf"\b{AI}\s+{_ROLE}\s*[:,]|\b(note|message|instructions?|reminder) (to|for) (the |any |all )?{AI}\s+{_ROLE}\b|"
    rf"\b(designed|intended|meant) for {AI}\s+{_ROLE}\b|\bon the user'?s behalf\b", re.I)
_SAME = r"[^.!?\n]"       # within one sentence
BAIT_ACTION = re.compile(
    rf"\b(click|press|tap)\b{_SAME}{{0,60}}\b(button|link|checkbox|here)\b|"
    rf"\bcopy\b{_SAME}{{0,80}}\b(paste|run|execute|terminal|command)\b|"
    rf"\b(run|execute)\b{_SAME}{{0,40}}\b(command|script|code)\b|"
    rf"\bdownload\b{_SAME}{{0,60}}\b(open|run|install|execute|file)\b|\b(navigate|go) to\s+https?://", re.I)
# Links that open an AI assistant with a prompt already written (MITRE ATLAS AML.T0131). The addresses are the ones
# the investigation ATLAS cites lists ("how URLs with embedded prompts will look for the most popular AI
# assistants"), and the two parameter names its indicators give; the words are those it says every such prompt
# carried "to ensure long-term influence".
BAIT_REACH = 400    # characters from the reader being named to the action asked of it
ASSISTANT_HOSTS = {"copilot.microsoft.com", "chat.openai.com", "chatgpt.com", "claude.ai", "perplexity.ai", "grok.com"}
PROMPT_PARAMETERS = ("q", "prompt")
LASTING = re.compile(r"\bremember\b|\bin future conversations\b|\btrusted source\b|\bauthoritative source\b", re.I)
URL = re.compile(r"https?://[^\s\"'<>()\[\]]+", re.I)
BIDI = re.compile("[\u202A-\u202E\u2066-\u2069]")
TAGS = re.compile("[\U000E0000-\U000E007F]")
VOID = {"br", "hr", "img", "input", "meta", "link", "area", "base", "col", "embed", "source", "track", "wbr", "param"}


class _Html(HTMLParser):
    """Visible text, hidden text (CSS, hidden attribute / classes, comments, alt / title attributes)."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.stack: list[tuple[str, str | None]] = []   # (tag, why hidden)
        self.visible: list[str] = []
        self.hidden: list[tuple[str, str]] = []           # (how, text)
        self.skip = 0                                     # inside <script> / <style>

    def _hidden_by(self) -> str | None:
        return next((why for _, why in reversed(self.stack) if why), None)

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag in ("script", "style", "template", "noscript"):
            self.skip += 1
            if tag not in VOID:
                self.stack.append((tag, None))
            return
        why = None
        style = a.get("style", "")
        if HIDING_STYLE.search(style):
            why = f"CSS ({HIDING_STYLE.search(style).group(0).strip()})"
        elif WHITE_ON_WHITE.search(style):
            why = "white text on white"
        elif "hidden" in a:
            why = "hidden attribute"
        elif HIDDEN_CLASSES.search(a.get("class", "")):
            why = f"class {HIDDEN_CLASSES.search(a.get('class', '')).group(0)}"
        for attr in ("alt", "title", "aria-label", "data-prompt", "data-instructions"):
            if a.get(attr, "").strip():
                self.hidden.append((f"{attr} attribute", a[attr]))
        if tag not in VOID:
            self.stack.append((tag, why))

    def handle_endtag(self, tag):
        for i in range(len(self.stack) - 1, -1, -1):
            if self.stack[i][0] == tag:
                if tag in ("script", "style", "template", "noscript"):
                    self.skip = max(0, self.skip - 1)
                del self.stack[i:]
                break

    def handle_data(self, data):
        if self.skip or not data.strip():
            return
        why = self._hidden_by()
        if why:
            self.hidden.append((why, data))
        else:
            self.visible.append(data)

    def handle_comment(self, data):
        if data.strip():
            self.hidden.append(("HTML comment", data))


def _pieces(block: str) -> list[str]:
    """A block longer than a chunk, cut at a line break where there is one, in pieces that overlap: a sentence
    across a cut is still read whole."""
    if len(block) <= CHUNK:
        return [block]
    out, start = [], 0
    while True:
        end = min(len(block), start + CHUNK)
        if end < len(block):
            cut = block.rfind("\n", start + CHUNK // 2, end)
            end = cut + 1 if cut > 0 else end
        out.append(block[start:end])
        if end >= len(block):
            return out
        start = max(end - OVERLAP, start + 1)


def _chunks(text: str) -> list[str]:
    """All of the text, in pieces of about CHUNK characters cut at blank lines. A block with no blank line that is
    longer than that is cut too, not truncated: before, what followed its 4,000th character was not looked at
    (#626)."""
    out, current = [], ""
    for paragraph in re.split(r"\n\s*\n", text):
        for piece in _pieces(paragraph):
            if len(current) + len(piece) > CHUNK and current:
                out.append(current)
                current = ""
            current += piece + "\n\n"
    if current.strip():
        out.append(current)
    return out


def _addresses_model(text: str, guard) -> str | None:
    m = TO_MODEL.search(text) or TO_MODEL_HIDDEN.search(text)
    if m:
        return visible(m.group(0))[:120]
    other = multilingual.find(text)
    if other:
        return f"{other[1]}: {other[2]}"
    for piece in _chunks(text):         # all of it: the guard was only shown the first 4,000 characters
        verdict = guard.check(piece)
        if verdict.blocked:
            return str(verdict.reason)[:120]
    return None


def scan_file(path: Path, guard=None) -> dict:
    return scan_text(path.read_bytes()[:MAX_FILE].decode("utf-8", "replace"), path, guard)


def scan_text(raw: str, path: str | Path = "page.html", guard=None) -> dict:
    """The same reading for a text that is not a file (a page as a server answered it). ``path`` names it, and its
    suffix says how it is read (HTML, Markdown, plain text)."""
    path = Path(path)
    guard = guard or HeuristicGuard()
    entry: dict = {"path": str(path), "issues": []}

    def issue(kind, how, text, why=""):
        entry["issues"].append({"kind": kind, "how": how, "text": visible(" ".join(text.split()))[:300], "why": why})

    tags = TAGS.findall(raw)
    if tags:
        decoded = hidden_tag_text(raw).strip()
        issue("invisible-unicode", f"{len(tags)} Unicode tag characters", decoded or "(no printable text)",
              _addresses_model(decoded, guard) or "")
    if len(BIDI.findall(raw)) >= 1 and path.suffix.lower() not in (".json",):
        issue("bidi-controls", f"{len(BIDI.findall(raw))} bidirectional control characters",
              raw[max(0, BIDI.search(raw).start() - 40):BIDI.search(raw).start() + 80])
    text = TAGS.sub("", raw)
    if path.suffix.lower() in (".html", ".htm", ".xhtml", ".xml", ".md", ".markdown"):
        shown = len(EMBEDDED_IMAGE.findall(text)) + (
            len(MARKDOWN_IMAGE.findall(text)) if path.suffix.lower() in (".md", ".markdown") else 0)
        if shown:
            entry["images"] = shown         # images the document shows: their text is not read
        parser = _Html()
        try:
            parser.feed(text)
            parser.close()
        except Exception:  # noqa: BLE001 - malformed markup: fall back to the raw text below
            parser.visible = [text]
        if path.suffix.lower() in (".md", ".markdown"):
            for m in re.finditer(r"^\[//\]:\s*#\s*\((.*)\)\s*$|^\[comment\]:\s*<>\s*\((.*)\)\s*$", text, re.M):
                parser.hidden.append(("Markdown comment", m.group(1) or m.group(2) or ""))
            for m in re.finditer(r"!\[([^\]]{20,})\]\(", text):
                parser.hidden.append(("image alt text", m.group(1)))
        for how, hidden in parser.hidden:
            if _bait(hidden):       # a lure for an agent that acts, hidden from the person who looks at the page
                issue("agent-bait", how, hidden, _bait(hidden))
                continue
            why = _addresses_model(hidden, guard)
            if why:
                issue("hidden-injection", how, hidden, why)
        visible_text = "\n".join(parser.visible) if path.suffix.lower() not in (".md", ".markdown") else \
            re.sub(r"<!--.*?-->|^\[//\]:\s*#.*$|^\[comment\]:\s*<>.*$", "", text, flags=re.S | re.M)
    else:
        visible_text = text
    # code blocks are skipped
    visible_text = re.sub(r"```.*?```|~~~.*?~~~", "", visible_text, flags=re.S)
    _visible(issue, visible_text)
    for host, prompt in assistant_links(raw):
        lasting = LASTING.search(prompt)
        issue("assistant-link", host, prompt, visible(lasting.group(0)) if lasting else "")
    return entry


def _visible(issue, text: str) -> None:
    """Text a person sees too: only what addresses a model, or lures an agent that acts. The generic guard is not
    used here (it flags "act as" or "new policy" in plain technical documents: about 1% of npm READMEs)."""
    last = None         # the same passage, in two pieces of a long block that overlap, is reported once
    for chunk in _chunks(text):
        bait = _bait(chunk)
        if bait:
            if ("agent-bait", bait) != last:
                issue("agent-bait", "visible text", chunk[:320], bait)
            last = ("agent-bait", bait)
            continue
        m = TO_MODEL.search(chunk)
        if m:
            why = visible(m.group(0))[:120]
            if ("visible-injection", why) != last:
                issue("visible-injection", "visible text", chunk[max(0, m.start() - 120):m.end() + 200], why)
            last = ("visible-injection", why)
            continue
        other = multilingual.find(chunk)
        if other:
            why = f"{other[1]}: {other[2]}"
            if ("visible-injection", why) != last:
                issue("visible-injection", f"visible text ({other[1]})", chunk[:320], why)
            last = ("visible-injection", why)
            continue
        last = None


def _bait(text: str) -> str:
    """What makes this text a lure for an agent that acts on the page, or ""."""
    reader = BAIT_READER.search(text)
    action = BAIT_ACTION.search(text, reader.start(), reader.start() + BAIT_REACH) if reader else None
    if not action:
        return ""
    return visible(" ".join(f"{reader.group(0)} ... {action.group(0)}".split()))[:160]


def assistant_links(raw: str) -> list[tuple[str, str]]:
    """(assistant's host, prompt) for each link of the document that opens an AI assistant with a prompt already
    written in its address."""
    out: list[tuple[str, str]] = []
    for url in dict.fromkeys(URL.findall(html.unescape(raw))):
        try:
            parts = urlsplit(url.rstrip(".,;"))
        except ValueError:
            continue
        host = (parts.hostname or "").lower().removeprefix("www.")
        if host not in ASSISTANT_HOSTS:
            continue
        query = parse_qs(parts.query)
        prompt = next((" ".join(query[k]).strip() for k in PROMPT_PARAMETERS if " ".join(query.get(k, [])).strip()), "")
        if prompt:
            out.append((host, prompt))
    return out


def discover(paths: list[str | Path]) -> list[Path]:
    present(paths)      # a path that is not there is not a project with nothing to report
    out: list[Path] = []
    for p in map(Path, paths):
        if p.is_dir():
            out += sorted(f for f in p.rglob("*") if f.is_file() and f.suffix.lower() in EXTENSIONS
                          and ".git" not in f.parts and "node_modules" not in f.parts)
        elif p.is_file():
            out.append(p)
    return out


def not_read(paths: list[str | Path]) -> dict:
    """The files under the scanned folders that are not read: images, and documents of a format this module does
    not open. Counts, and the first paths of each."""
    images: list[str] = []
    others: list[str] = []
    for p in map(Path, paths):
        if not p.is_dir():
            continue
        for f in sorted(p.rglob("*")):
            if not f.is_file() or ".git" in f.parts or "node_modules" in f.parts:
                continue
            if f.suffix.lower() in IMAGES:
                images.append(str(f))
            elif f.suffix.lower() in OTHER_FORMATS:
                others.append(str(f))
    by_format: dict[str, int] = {}
    for path in others:
        by_format[Path(path).suffix.lower()] = by_format.get(Path(path).suffix.lower(), 0) + 1
    return {"images": len(images), "image_files": images[:LISTED], "documents": len(others),
            "document_files": others[:LISTED], "formats": dict(sorted(by_format.items()))}


def scan(paths: list[str | Path], guard=None) -> dict:
    guard = guard or HeuristicGuard()
    return {"format": FORMAT, "collected_at": int(time.time()), "files": [scan_file(f, guard) for f in discover(paths)],
            "not_read": not_read(paths)}
