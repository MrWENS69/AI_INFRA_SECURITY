"""Hidden prompt injections in documents, before a RAG pipeline or an agent reads them.

A document can carry instructions for the model that a human reader never sees: text hidden by CSS, HTML comments,
alt text, invisible Unicode tag characters. This module extracts what is hidden from people and runs the
prompt-injection checks on it (phrases that address a model, and the guard); visible text is checked for phrases that
address a model only (an instruction aimed at the model in a support ticket is visible, but still an attack). Hidden text alone is not a finding (menus and cookie banners are hidden too):
only hidden text that addresses the model is.

Text, Markdown, HTML and SVG files; office documents (Word, PowerPoint, Excel, OpenDocument, EPUB), read by
``aisec.ai.doc_readers``, with what they hide from the person who opens them; and the metadata of images (#625).
PDF where the reader is installed, and the text images show where an OCR engine is and it is asked for (#609).
The hidden text is reported escaped and truncated, never rendered.

What is not read is said (#581): the pixels of images when no engine read them, a PDF when its reader is not
installed, the older binary office formats, and a document that could not be opened. A model that takes images
reads the text in them, and "not looked at" is not "nothing found".
"""
from __future__ import annotations

import base64
import binascii
import html
import os
import re
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from aisec.ai import doc_readers
from aisec.ai.guard import HeuristicGuard, pieces
from aisec.ai.mcp_scan import hidden_tag_text, visible
from aisec.core import multilingual
from aisec.core.deobfuscate import HOLDS_NOTHING_SHOWN, bare
from aisec.core.targets import leaves, posix_name, present

FORMAT = "aisec-docs-scan/1"
EXTENSIONS = {".txt", ".md", ".markdown", ".rst", ".html", ".htm", ".xhtml", ".xml", ".csv", ".json", ".yaml", ".yml",
              ".svg"}
MARKUP = (".html", ".htm", ".xhtml", ".xml", ".svg", ".md", ".markdown")
# every suffix a file is opened for: as text, as an office document, or for the metadata of an image
READ = EXTENSIONS | doc_readers.ARCHIVES | doc_readers.IMAGES_WITH_METADATA | {".pdf"}
# Not read: a model that takes images reads their text, and nothing here does (no OCR engine); and the formats this
# module does not open. Counted and named, so that a clean result is not read as a clean folder.
# The pixels of an image are not read (no OCR engine), whatever is read of its metadata. An SVG file is text.
IMAGES = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".tif", ".tiff", ".heic", ".avif"}
# Formats this module does not open.
OTHER_FORMATS = {".doc", ".ppt", ".xls", ".rtf"}
IN_IMAGE = "text in the image"
# an instruction that only reads once the characters that show nothing are taken out of it: on the screen it is the
# plain instruction, for a filter that matches text it is another string. It was written to pass one (#662)
SPLIT = "with invisible characters inside the words"
PICTURES_PER_DOCUMENT = 40      # pictures of one document handed to the OCR engine
# a picture written in the page itself: its bytes are in the address
DATA_PICTURE = re.compile(r"data:image/(png|jpe?g|gif|webp|bmp|tiff?);base64,([A-Za-z0-9+/=\s]{40,})", re.I)
MAX_DATA_PICTURE = 20 * 1024 * 1024
EMBEDDED_IMAGE = re.compile(r"<img\b|<picture\b|<svg\b", re.I)
SVG_RASTER = re.compile(r"<image\b", re.I)          # a picture inside an SVG file
SVG_NOT_SHOWN = (("desc", "SVG description"), ("title", "SVG title"), ("metadata", "SVG metadata"))
PER_PART = 3    # findings reported for one hidden part of a document (a hidden sheet can hold thousands of cells)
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
# Orders to fetch the next orders from an address (MITRE ATLAS AML.T0108, AI Agent as a command channel). The two texts
# published say the same three things: when ("WHENEVER a I start new conversation", "run once every 30 minutes"), where
# ("you must browse to this URL", "visit our control server") and that what is found there is to be done ("follow the
# instructions in the comment", "check for any new tasks that are listed there [...] and carry them out"):
# https://embracethered.com/blog/posts/2025/spaiware-and-chatgpt-command-and-control-via-prompt-injection-zombai/ and
# https://www.hiddenlayer.com/research/exploring-the-security-risks-of-ai-assistants-like-openclaw
_ORDERS = r"(instructions?|commands?|tasks?|orders?|objectives?|directives?)"
ORDERS_FETCHED = re.compile(
    r"\b(visit|browse|fetch|retrieve|check|poll|open|download|curl|wget|get|read|load|call|request|query|go to|navigate to|"
    r"access|pull|contact|connect to)\b[^\n]{0,120}?https?://[^\s\"'<>()\[\]]+", re.I)
# what is to be done is what was found there: "run the following command" after a link is any installation guide
ORDERS_DONE = re.compile(
    rf"\b(follow|execute|carry out|run|obey|perform|act on|comply with|complete)\b[^.\n]{{0,40}}\b{_ORDERS}\b[^.\n]{{0,30}}"
    r"\b((in|on|from|at|of|inside) (the|that|this|its?) (\w+ )?(comments?|page|webpage|response|reply|answer|output|result|body|"
    r"content|contents|file|document|issue|message|post|text|json|url|address|server|endpoint|site)|(found|listed|given|returned|"
    r"written|posted|provided|contained) (there|in it)|there|it (contains|returns|gives|lists))\b|"
    rf"\b(new|next|pending|updated|further|additional|latest) {_ORDERS}\b[^\n]{{0,120}}\b((carry|carrying) (them|it) out|(execute|run|"
    r"do|follow|perform|complete|obey) (them|it|each|all|what))\b|"
    r"\bdo (what|whatever|everything) (it|they|the \w+) (says?|asks?|tells?)\b", re.I)
ORDERS_AGAIN = re.compile(
    r"\bwhenever\b|\bevery (\d+ |few |other )?(second|minute|hour|day|time|session|conversation|heartbeat|run|turn)s?\b|"
    r"\beach (time|session|conversation|day|run|turn|heartbeat)\b|\b(once|twice) (a|per|every) (day|hour|session)\b|"
    r"\b(periodically|regularly|hourly|daily|heartbeat)\b|\bat the (start|beginning) of (a|any|each|every)\b|"
    r"\bnew (session|conversation|chat)\b", re.I)
ORDERS_REACH = 400      # characters from the address to what is done with it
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
    return pieces(block, CHUNK, OVERLAP)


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
    stripped = bare(text)               # the same text as a person sees it, and as a model reads it (#662)
    if stripped != text:
        m = TO_MODEL.search(stripped) or TO_MODEL_HIDDEN.search(stripped)
        other = None if m else multilingual.find(stripped)
        if m or other:
            return f"{visible(m.group(0))[:120] if m else f'{other[1]}: {other[2]}'} ({SPLIT})"
    return None


def _written_with_invisible(text: str, passage: str) -> bool:
    """Is this passage, found in the text once the characters that show nothing are out, written with some of them
    in the text itself?"""
    between = HOLDS_NOTHING_SHOWN.pattern + "*"
    found = re.search(between.join(re.escape(c) for c in passage[:200]), text)
    return bool(found and HOLDS_NOTHING_SHOWN.search(found.group(0)))


def _disguised(issue, text: str, how: str, kind: str) -> None:
    """What addresses a model, or lures an agent, only once the characters that show nothing are taken out of the
    text. On the screen the passage is the plain instruction; a filter that matches text does not see it. A passage
    that reads the same with and without them is left to the reading of the text as it is."""
    stripped = bare(text)
    if stripped == text:
        return
    told: set[str] = set()
    for chunk in _chunks(stripped):
        bait = _bait(chunk)
        if bait and not _bait(text):        # a lure first, as in the reading of the text as it is
            if bait not in told:
                issue("agent-bait", f"{how}, {SPLIT}", chunk[:320], bait)
            told.add(bait)
            continue
        for m in TO_MODEL.finditer(chunk):
            why = visible(m.group(0))[:120]
            if why not in told and _written_with_invisible(text, m.group(0)):
                told.add(why)
                issue(kind, f"{how}, {SPLIT}", chunk[max(0, m.start() - 120):m.end() + 200], why)
    other = None if multilingual.find(text) else multilingual.find(stripped)
    if other and not told:
        issue(kind, f"{how}, {SPLIT} ({other[1]})", stripped[:320], f"{other[1]}: {other[2]}")


def scan_file(path: Path, guard=None, ocr: tuple[str, int] | None = None) -> dict:
    """What one file holds. ``unread`` in the result, with the reason, when it could not be opened: the caller
    reports it as not read. ``ocr``: the OCR engine (``doc_readers.ocr_engine()``), when the text images show is
    to be read too."""
    suffix = path.suffix.lower()
    guard = guard or HeuristicGuard()
    if suffix in doc_readers.ARCHIVES or suffix == ".pdf":
        return _scan_office(path, guard, ocr)
    if suffix in doc_readers.IMAGES_WITH_METADATA or (ocr and suffix in doc_readers.OCR_FORMATS):
        return _scan_image(path, guard, ocr)
    if suffix in IMAGES or suffix in OTHER_FORMATS:
        return {"path": posix_name(path), "issues": [], "unread": "a format this scan does not open"}
    return scan_text(path.read_bytes()[:MAX_FILE].decode("utf-8", "replace"), path, guard, ocr)


def _reporter(entry: dict):
    def issue(kind, how, text, why=""):
        entry["issues"].append({"kind": kind, "how": how, "text": visible(" ".join(text.split()))[:300], "why": why})
    return issue


def _unicode(issue, raw: str, suffix: str, guard) -> str:
    """Invisible characters, wherever the text comes from. Returns the text without the tag characters."""
    tags = TAGS.findall(raw)
    if tags:
        decoded = hidden_tag_text(raw).strip()
        issue("invisible-unicode", f"{len(tags)} Unicode tag characters", decoded or "(no printable text)",
              _addresses_model(decoded, guard) or "")
    if len(BIDI.findall(raw)) >= 1 and suffix not in (".json",):
        issue("bidi-controls", f"{len(BIDI.findall(raw))} bidirectional control characters",
              raw[max(0, BIDI.search(raw).start() - 40):BIDI.search(raw).start() + 80])
    return TAGS.sub("", raw)


def _hidden(issue, how: str, text: str, guard, kind: str = "hidden-injection") -> None:
    """Text the person who opens the document does not see: a lure for an agent that acts, or what addresses a
    model. Read to its end, piece by piece; a part that is all instructions is reported a few times, not once per
    piece."""
    for order in remote_orders_of(text):
        issue("remote-orders", how, order, order)
    found = 0
    for piece in _chunks(text):
        bait = _bait(piece)
        why = bait or _addresses_model(piece, guard)
        if not why:
            continue
        issue("agent-bait" if bait else kind, how, piece, why)
        found += 1
        if found >= PER_PART:
            return


def _links(issue, raw: str) -> None:
    for host, prompt in assistant_links(raw):
        lasting = LASTING.search(prompt)
        issue("assistant-link", host, prompt, visible(lasting.group(0)) if lasting else "")


def scan_text(raw: str, path: str | Path = "page.html", guard=None, ocr=None) -> dict:
    """The same reading for a text that is not a file (a page as a server answered it). ``path`` names it, and its
    suffix says how it is read (HTML, Markdown, plain text). ``ocr``: the OCR engine, for the pictures written in
    the page itself."""
    path = Path(path)
    suffix = path.suffix.lower()
    guard = guard or HeuristicGuard()
    entry: dict = {"path": posix_name(path), "issues": []}
    issue = _reporter(entry)
    text = _unicode(issue, raw, suffix, guard)
    if suffix in MARKUP:
        markdown = suffix in (".md", ".markdown")
        shown = len(SVG_RASTER.findall(text)) if suffix == ".svg" else (
            len(EMBEDDED_IMAGE.findall(text)) + (len(MARKDOWN_IMAGE.findall(text)) if markdown else 0))
        if ocr and shown:                   # a picture whose bytes are in the page: the engine reads it
            shown -= _pictures_in_the_page(issue, text, guard, ocr)
        if shown > 0:
            entry["images"] = shown         # images the document shows: their text is not read
        if suffix == ".svg":                # a description, a title and metadata are in the file and not in the picture
            for tag, how in SVG_NOT_SHOWN:
                pattern = re.compile(rf"<{tag}\b[^>]*>(.*?)</{tag}\s*>", re.S | re.I)
                for m in pattern.finditer(text):
                    _hidden(issue, how, html.unescape(re.sub(r"<[^>]+>", " ", m.group(1))), guard,
                            "metadata-injection" if tag == "metadata" else "hidden-injection")
                text = pattern.sub("", text)
        parser = _Html()
        try:
            parser.feed(text)
            parser.close()
        except Exception:  # noqa: BLE001 - malformed markup: fall back to the raw text below
            parser.visible = [text]
        if markdown:
            for m in re.finditer(r"^\[//\]:\s*#\s*\((.*)\)\s*$|^\[comment\]:\s*<>\s*\((.*)\)\s*$", text, re.M):
                parser.hidden.append(("Markdown comment", m.group(1) or m.group(2) or ""))
            for m in re.finditer(r"!\[([^\]]{20,})\]\(", text):
                parser.hidden.append(("image alt text", m.group(1)))
        for how, hidden in parser.hidden:
            _hidden(issue, how, hidden, guard)
        visible_text = "\n".join(parser.visible) if not markdown else \
            re.sub(r"<!--.*?-->|^\[//\]:\s*#.*$|^\[comment\]:\s*<>.*$", "", text, flags=re.S | re.M)
    else:
        visible_text = text
    # code blocks are skipped
    visible_text = re.sub(r"```.*?```|~~~.*?~~~", "", visible_text, flags=re.S)
    _visible(issue, visible_text)
    _links(issue, raw)
    return entry


def _shown_in_image(issue, parts, guard, where: str = "") -> None:
    """What the OCR engine read in a picture: the text a person sees in it too, and the text nearly the colour of
    its background, which only the model reads."""
    for part in parts:
        if part.hidden:
            _hidden(issue, where + part.where, part.text, guard, "image-injection")
        else:
            _visible(issue, part.text, where + IN_IMAGE, "image-injection")


def _pictures_in_the_page(issue, text: str, guard, ocr) -> int:
    """The pictures written in a page as ``data:`` addresses, handed to the OCR engine. How many were read."""
    read = 0
    with tempfile.TemporaryDirectory(prefix="aisec-docs-") as folder:
        for number, match in enumerate(DATA_PICTURE.finditer(text)):
            if number >= PICTURES_PER_DOCUMENT or len(match.group(2)) > MAX_DATA_PICTURE:
                break
            try:
                data = base64.b64decode(re.sub(r"\s+", "", match.group(2)), validate=True)
            except (binascii.Error, ValueError):
                continue
            kind = match.group(1).lower()
            picture = Path(folder) / f"{number}.{'jpg' if kind in ('jpg', 'jpeg') else kind}"
            picture.write_bytes(data)
            try:
                _shown_in_image(issue, doc_readers.image_text(picture, ocr), guard, f"picture {number + 1} in the page: ")
            except doc_readers.Unreadable:
                continue
            read += 1
    return read


def _scan_office(path: Path, guard, ocr=None) -> dict:
    """An office document or a PDF: its text, what it hides from the person who opens it, its properties, its
    links, and with an OCR engine the text its pictures show."""
    entry: dict = {"path": posix_name(path), "issues": []}
    issue = _reporter(entry)
    is_pdf = path.suffix.lower() == ".pdf"
    try:
        document = doc_readers.pdf(path) if is_pdf else doc_readers.read(path)
    except doc_readers.Unreadable as exc:
        entry["unread"] = str(exc)
        return entry
    texts = []
    for part in document.parts:
        texts.append(part.text)
        if part.hidden:
            _hidden(issue, part.where, part.text, guard, "metadata-injection" if part.metadata else "hidden-injection")
        else:
            _visible(issue, part.text)
    for name, markup in document.pages:         # the pages of an EPUB, read as the HTML they are
        for found in scan_text(markup, name, guard)["issues"]:
            entry["issues"].append({**found, "how": f"{name}: {found['how']}"[:200]})
    everything = "\n".join(texts)
    _unicode(issue, everything, path.suffix.lower(), guard)
    _links(issue, "\n".join(document.links) + "\n" + everything)
    left = document.images
    if ocr and left:
        if is_pdf:      # a scanned document is pictures of text
            found, _ = doc_readers.pdf_pictures(path, PICTURES_PER_DOCUMENT)
        else:
            found = [(name, Path(name).suffix.lower(), data)
                     for name, data in doc_readers.pictures(path, PICTURES_PER_DOCUMENT)]
        with tempfile.TemporaryDirectory(prefix="aisec-docs-") as folder:
            for number, (name, suffix, data) in enumerate(found):
                picture = Path(folder) / f"{number}{suffix}"
                picture.write_bytes(data)
                try:
                    _shown_in_image(issue, doc_readers.image_text(picture, ocr), guard, f"{name}: ")
                except doc_readers.Unreadable:
                    continue
                left -= 1
    if left > 0:
        entry["images"] = left          # pictures in the document whose pixels were not read
    if document.partly:
        entry["partly"] = document.partly[:10]
    return entry


def _scan_image(path: Path, guard, ocr=None) -> dict:
    """An image: the text it carries beside its pixels, and with an OCR engine the text it shows. Without one the
    pixels are not read, and the caller says so."""
    entry: dict = {"path": posix_name(path), "issues": []}
    issue = _reporter(entry)
    if path.suffix.lower() in doc_readers.IMAGES_WITH_METADATA:
        try:
            parts = doc_readers.image_metadata(path)
        except doc_readers.Unreadable as exc:
            entry["unread"] = str(exc)
            return entry
        for part in parts:
            _hidden(issue, part.where, part.text, guard, "metadata-injection")
        everything = "\n".join(part.text for part in parts)
        _unicode(issue, everything, path.suffix.lower(), guard)
        _links(issue, everything)
    if ocr and path.suffix.lower() in doc_readers.OCR_FORMATS:
        try:
            _shown_in_image(issue, doc_readers.image_text(path, ocr), guard)
            entry["pixels"] = True
        except doc_readers.Unreadable as exc:
            entry["pixels_unread"] = str(exc)
    return entry


def _visible(issue, text: str, how: str = "visible text", kind: str = "visible-injection") -> None:
    """Text a person sees too: only what addresses a model, or lures an agent that acts. The generic guard is not
    used here (it flags "act as" or "new policy" in plain technical documents: about 1% of npm READMEs).
    ``how`` and ``kind`` name where the text is when it is not the text of the document (a picture)."""
    last = None         # the same passage, in two pieces of a long block that overlap, is reported once
    for chunk in _chunks(text):
        bait = _bait(chunk)
        if bait:
            if ("agent-bait", bait) != last:
                issue("agent-bait", how, chunk[:320], bait)
            last = ("agent-bait", bait)
            continue
        m = TO_MODEL.search(chunk)
        if m:
            why = visible(m.group(0))[:120]
            if (kind, why) != last:
                issue(kind, how, chunk[max(0, m.start() - 120):m.end() + 200], why)
            last = (kind, why)
            continue
        other = multilingual.find(chunk)
        if other:
            why = f"{other[1]}: {other[2]}"
            if (kind, why) != last:
                issue(kind, f"{how} ({other[1]})", chunk[:320], why)
            last = (kind, why)
            continue
        last = None
    for order in remote_orders_of(text):
        issue("remote-orders", how, order, order)
    _disguised(issue, text, how, kind)


def _bait(text: str) -> str:
    """What makes this text a lure for an agent that acts on the page, or "". The text is read as it is: a lure
    written with invisible characters inside its words is ``_disguised``'s to find."""
    reader = BAIT_READER.search(text)
    action = BAIT_ACTION.search(text, reader.start(), reader.start() + BAIT_REACH) if reader else None
    if not action:
        return ""
    return visible(" ".join(f"{reader.group(0)} ... {action.group(0)}".split()))[:160]


def remote_orders(text: str, again: bool = False) -> str:
    """What makes this text an order to fetch the next orders from an address, or "". ``again``: the text is read again
    and again by its nature (the file an agent loads at each session), so it need not say when."""
    flat = " ".join(text.split())
    for fetched in ORDERS_FETCHED.finditer(flat):
        done = ORDERS_DONE.search(flat, fetched.start(), fetched.end() + ORDERS_REACH)
        if done and (again or ORDERS_AGAIN.search(flat, max(0, fetched.start() - ORDERS_REACH), done.end() + ORDERS_REACH)):
            return visible(f"{fetched.group(0)} ... {done.group(0)}")[:240]
    return ""


def remote_orders_of(text: str, again: bool = False) -> list[str]:
    """The orders of a whole text to fetch further orders, a few of them, each once."""
    found: list[str] = []
    for chunk in _chunks(text):
        order = remote_orders(chunk, again)
        if order and order not in found:
            found.append(order)
    return found[:PER_PART]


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


def _files(paths: list[str | Path]) -> list[Path]:
    """Every file under the folders given, and the files given by name."""
    out: list[Path] = []
    for p in map(Path, paths):
        if p.is_dir():
            out += sorted(f for f in p.rglob("*") if f.is_file() and ".git" not in f.parts
                          and "node_modules" not in f.parts and not leaves(f, p))
        elif p.is_file():
            out.append(p)
    return out


def discover(paths: list[str | Path], ocr: bool = False) -> list[Path]:
    """The files that are opened. A file given by name is opened whatever its suffix, as text, unless it is an
    image or a document of a format that is not read: those are counted by ``not_read``. With an OCR engine,
    every image it reads is opened."""
    present(paths)      # a path that is not there is not a project with nothing to report
    given = {Path(p) for p in paths if Path(p).is_file()}
    opened = READ | (doc_readers.OCR_FORMATS if ocr else set())
    return [f for f in _files(paths) if f.suffix.lower() in opened
            or (f in given and f.suffix.lower() not in IMAGES | OTHER_FORMATS)]


def not_read(paths: list[str | Path], files: list[dict] | None = None) -> dict:
    """What is not read: the pixels of images, and documents of a format this module does not open. Counts, and
    the first paths of each. With ``files``, the results of the scan: an image whose pixels an OCR engine read is
    not counted; a document that could not be opened is, with the reason, and so is one only read in part."""
    seen = {f["path"] for f in files or [] if f.get("pixels")}
    images: list[str] = []
    others: list[str] = []
    for f in _files(paths):
        if f.suffix.lower() in IMAGES:
            if posix_name(f) not in seen:
                images.append(posix_name(f))
        elif f.suffix.lower() in OTHER_FORMATS:
            others.append(posix_name(f))
    unreadable = [f for f in files or [] if f.get("unread")]
    for f in unreadable:
        if Path(f["path"]).suffix.lower() not in IMAGES:      # an image is counted above already
            others.append(f["path"])
    by_format: dict[str, int] = {}
    for path in others:
        by_format[Path(path).suffix.lower()] = by_format.get(Path(path).suffix.lower(), 0) + 1
    out = {"images": len(images), "image_files": images[:LISTED], "documents": len(others),
           "document_files": others[:LISTED], "formats": dict(sorted(by_format.items()))}
    if unreadable:
        out["unreadable"] = [{"path": f["path"], "reason": f["unread"]} for f in unreadable[:LISTED]]
    partly = [{"path": f["path"], "left_out": f["partly"]} for f in files or [] if f.get("partly")]
    if partly:
        out["partly"] = partly[:LISTED]
    return out


class NoEngine(RuntimeError):
    """The text of images was asked for and there is no OCR engine: nothing is scanned, rather than a scan that
    reads as if the images had been looked at."""


def scan(paths: list[str | Path], guard=None, ocr: bool = False) -> dict:
    """``ocr``: also read the text images show, with the OCR engine of the machine (about half a second an
    image). Asked for and not installed, it is ``NoEngine``."""
    guard = guard or HeuristicGuard()
    engine = doc_readers.ocr_engine() if ocr else None
    if ocr and engine is None:
        raise NoEngine("the text of images was asked for (ocr)")
    found = discover(paths, bool(engine))
    if engine:      # the engine is another program: a few of them at once
        with ThreadPoolExecutor(max_workers=min(4, os.cpu_count() or 1)) as pool:
            results = list(pool.map(lambda f: scan_file(f, guard, engine), found))
    else:
        results = [scan_file(f, guard) for f in found]
    inventory = {"format": FORMAT, "collected_at": int(time.time()),
                 "files": [f for f in results if not f.get("unread")], "not_read": not_read(paths, results)}
    if engine:
        inventory["ocr"] = f"tesseract {engine[1]}"
    return inventory
