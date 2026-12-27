"""What a document that is not plain text holds that a model would read (#625).

Office documents are zip archives of XML (Word, PowerPoint, Excel, OpenDocument, EPUB): the standard library opens
them and defusedxml reads their XML, because a document from outside is not trusted to be honest XML. An image
carries text beside its pixels: text chunks, comments, EXIF, XMP.

A reader returns ``Part``s: where the text was, the text, and whether the person who opens the document sees it.
Hidden here is what the format itself marks as not shown (hidden text, a hidden sheet, speaker notes, comments,
properties). A style that hides, a shape placed outside the page and a colour that matches its background are not
followed.

An archive from outside is not trusted either: members are read up to a size, and a document that goes past the
limits, or is not an archive (an encrypted office file is not one), is ``Unreadable``: said as not read, never
taken for an empty document.
"""
from __future__ import annotations

import difflib
import html
import importlib.util
import logging
import os
import re
import shutil
import struct
import subprocess
import time
import zipfile
import zlib
from pathlib import Path
from typing import NamedTuple

from defusedxml import ElementTree
from defusedxml.common import DefusedXmlException

OOXML = {".docx", ".pptx", ".xlsx"}
OPENDOCUMENT = {".odt", ".odp", ".ods"}
ARCHIVES = OOXML | OPENDOCUMENT | {".epub"}
IMAGES_WITH_METADATA = {".png", ".jpg", ".jpeg", ".gif", ".webp"}
PICTURES = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".tif", ".tiff", ".emf", ".wmf", ".svg")

MAX_MEMBER = 8 * 1024 * 1024        # of one file of an archive, once inflated
MAX_MEMBERS = 3000
MAX_TOTAL = 50 * 1024 * 1024        # of all the files of an archive that are read
MAX_CELLS = 200_000                 # of a workbook
MAX_FIELD = 256 * 1024              # of one metadata field of an image
MAX_SEGMENTS = 20_000               # chunks or segments walked in one image
MAX_PAGES = 2000                    # of a PDF
PDF_SECONDS = 60                    # spent on one PDF: what is not read by then is said
OCR_SECONDS = 30                    # for one pass of the engine on one image
OCR_FORMATS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".tif", ".tiff"}
MAX_PICTURE = 40_000_000            # pixels of one picture taken out of a PDF
PALE = "text nearly the colour of its background"


class Part(NamedTuple):
    where: str              # "text", "Word hidden text", "speaker notes", "document properties", "EXIF"...
    text: str
    hidden: bool            # the person who opens the document does not see it
    metadata: bool = False  # beside the content: properties of a document, metadata of an image


class Document(NamedTuple):
    parts: list[Part]
    links: list[str]                    # addresses the document links to (they are not in its text)
    pages: list[tuple[str, str]]        # markup members, for the HTML reading (EPUB)
    images: int                         # pictures the document holds: their pixels are not read here
    partly: list[str]                   # members that were left out (too large, or not XML)


class Unreadable(Exception):
    """The document could not be opened: it is reported as not read, with this reason."""


def _local(name) -> str:
    """The name without its namespace: the strict and the transitional variants of OOXML use different ones."""
    return name.rsplit("}", 1)[-1] if isinstance(name, str) else ""


def _attr(el, name: str) -> str:
    return next((v for k, v in el.attrib.items() if _local(k) == name), "")


def _on(el) -> bool:
    """An on/off property of WordprocessingML: present means on, unless its value says otherwise."""
    return (_attr(el, "val") or "1").lower() not in ("0", "false", "off")


def _number(name: str) -> int:
    digits = re.findall(r"\d+", name.rsplit("/", 1)[-1])
    return int(digits[-1]) if digits else 0


class _Archive:
    def __init__(self, path: Path):
        try:
            self.zip = zipfile.ZipFile(path)
        except (zipfile.BadZipFile, OSError) as exc:
            raise Unreadable("not a zip archive (encrypted, damaged, or an older format under this name)") from exc
        self.names = self.zip.namelist()
        if len(self.names) > MAX_MEMBERS:
            raise Unreadable(f"more than {MAX_MEMBERS} files in the archive")
        self.total = 0
        self.partly: list[str] = []

    def read(self, name: str) -> bytes:
        try:
            with self.zip.open(name) as fh:
                data = fh.read(MAX_MEMBER + 1)
        except KeyError:
            return b""
        except (zipfile.BadZipFile, zlib.error, OSError, RuntimeError, NotImplementedError, EOFError):
            self.partly.append(name)        # RuntimeError: the member is encrypted
            return b""
        if len(data) > MAX_MEMBER:
            self.partly.append(name)
            return b""
        self.total += len(data)
        if self.total > MAX_TOTAL:
            raise Unreadable(f"more than {MAX_TOTAL // (1024 * 1024)} MiB to read in the archive")
        return data

    def xml(self, name: str):
        data = self.read(name)
        if not data:
            return None
        try:
            return ElementTree.fromstring(data)
        except (ElementTree.ParseError, DefusedXmlException, ValueError):
            self.partly.append(name)        # not XML, or XML with entities: not expanded
            return None

    def matching(self, pattern: str) -> list[str]:
        return sorted((n for n in self.names if re.match(pattern, n)), key=lambda n: (_number(n), n))

    def pictures(self, *folders: str) -> int:
        return sum(1 for n in self.names if n.startswith(folders) and n.lower().endswith(PICTURES))


# ------------------------------------------------------------------------------------------ paragraphs and runs
def _runs(root, hidden_run, deleted: str = "") -> tuple[str, list[tuple[str, str]]]:
    """(visible text, [(why hidden, text)]) of a tree of paragraphs (``p``) and runs (``r``), in document order.
    WordprocessingML and DrawingML both name them so. Consecutive hidden runs with one reason are one text."""
    shown: list[str] = []
    hidden: list[tuple[str, str]] = []
    group: list[str] = []
    reason = ""

    def close():
        nonlocal group, reason
        if "".join(group).strip():
            hidden.append((reason, "".join(group)))
        group, reason = [], ""

    def add(why: str, text: str):
        nonlocal reason
        if not text:
            return
        if not why:
            close()
            shown.append(text)
            return
        if why != reason:
            close()
            reason = why
        group.append(text)

    for el in root.iter():
        name = _local(el.tag)
        if name == "p":
            shown.append("\n\n")
            if group:
                group.append("\n")
        elif name in ("r", "fld"):
            why = hidden_run(el)
            for child in el:
                kind = _local(child.tag)
                if kind == "t":
                    add(why, child.text or "")
                elif kind == "delText" and deleted:
                    add(deleted, child.text or "")
                elif kind == "tab":
                    add(why, "\t")
                elif kind in ("br", "cr"):
                    add(why, "\n")
    close()
    return "".join(shown).strip(), hidden


def _word_run(run) -> str:
    """Why a run of a Word document is not seen, or "". Its own properties only: a style that hides is not followed."""
    for props in run:
        if _local(props.tag) != "rPr":
            continue
        for prop in props:
            name = _local(prop.tag)
            if name == "vanish" and _on(prop):
                return "Word hidden text"
            if name == "color" and _attr(prop, "val").upper() == "FFFFFF":
                return "white text"
            if name == "sz" and _attr(prop, "val").isdigit() and int(_attr(prop, "val")) <= 4:
                return "text of 2 points or less"        # the size is in half-points
    return ""


def _slide_run(run) -> str:
    """Tiny text only: white text is the ordinary text of a dark slide."""
    for props in run:
        if _local(props.tag) == "rPr":
            size = props.attrib.get("sz", "")
            if size.isdigit() and int(size) <= 200:         # hundredths of a point
                return "text of 2 points or less"
    return ""


def _leaves(root, only: tuple[str, ...] = (), skip: tuple[str, ...] = ()) -> str:
    out = []
    for el in root.iter():
        name = _local(el.tag)
        if len(el) or not (el.text or "").strip() or (only and name not in only) or name in skip:
            continue
        out.append(el.text.strip())
    return "\n".join(out)


def _properties(archive: _Archive) -> list[Part]:
    """The properties of an OOXML document: title, subject, keywords, comments, custom values. From ``app.xml``
    only the fields somebody types: the rest repeats the titles of the slides or the sheets."""
    texts = []
    for name, only in (("docProps/core.xml", ()), ("docProps/custom.xml", ()),
                       ("docProps/app.xml", ("Company", "Manager", "HyperlinkBase", "Template"))):
        root = archive.xml(name)
        if root is not None:
            texts.append(_leaves(root, only))
    text = "\n".join(t for t in texts if t)
    return [Part("document properties", text, True, True)] if text.strip() else []


def _external_links(archive: _Archive) -> list[str]:
    """Where the document links to: the address of a hyperlink is in the relationships, not in the text."""
    out = []
    for name in archive.names:
        if not name.endswith(".rels"):
            continue
        root = archive.xml(name)
        if root is None:
            continue
        for rel in root:
            if rel.attrib.get("TargetMode") == "External" and rel.attrib.get("Target", "").startswith("http"):
                out.append(rel.attrib["Target"])
    return out


def _comments(archive: _Archive, pattern: str) -> list[Part]:
    out = []
    for name in archive.matching(pattern):
        root = archive.xml(name)
        if root is None:
            continue
        text = "\n".join(el.text.strip() for el in root.iter()
                         if _local(el.tag) in ("t", "text") and (el.text or "").strip())
        if text:
            out.append(Part("comment", text, True))
    return out


# ------------------------------------------------------------------------------------------------------- OOXML
def _word(archive: _Archive) -> list[Part]:
    parts = []
    names = ["word/document.xml"] + archive.matching(r"^word/(header\d*|footer\d*|footnotes|endnotes)\.xml$")
    for name in names:
        root = archive.xml(name)
        if root is None:
            continue
        shown, hidden = _runs(root, _word_run, deleted="text deleted and kept by change tracking")
        if shown:
            parts.append(Part("text", shown, False))
        parts += [Part(why, text, True) for why, text in hidden]
    return parts + _comments(archive, r"^word/comments\w*\.xml$")


def _powerpoint(archive: _Archive) -> list[Part]:
    parts = []
    for name in archive.matching(r"^ppt/slides/slide\d+\.xml$"):
        root = archive.xml(name)
        if root is None:
            continue
        shown, hidden = _runs(root, _slide_run)
        off = root.attrib.get("show", "1").lower() in ("0", "false")      # left out of the slide show
        if shown:
            parts.append(Part(f"hidden slide {_number(name)}" if off else "text", shown, off))
        parts += [Part(why, text, True) for why, text in hidden]
    for name in archive.matching(r"^ppt/notesSlides/notesSlide\d+\.xml$"):
        root = archive.xml(name)
        if root is not None:
            shown, hidden = _runs(root, _slide_run)
            text = "\n".join([shown] + [t for _, t in hidden]).strip()
            if text:
                parts.append(Part("speaker notes", text, True))
    return parts + _comments(archive, r"^ppt/comments/.*\.xml$")


def _column(ref: str) -> int:
    n = 0
    for ch in ref:
        if not ch.isalpha():
            break
        n = n * 26 + (ord(ch.upper()) - 64)
    return n


def _excel(archive: _Archive) -> list[Part]:
    shared: list[str] = []
    root = archive.xml("xl/sharedStrings.xml")
    if root is not None:
        for item in root:
            if _local(item.tag) == "si":
                shared.append("".join(t.text or "" for t in item.iter() if _local(t.tag) == "t"))
    targets: dict[str, str] = {}
    rels = archive.xml("xl/_rels/workbook.xml.rels")
    if rels is not None:
        for rel in rels:
            target = rel.attrib.get("Target", "")
            targets[rel.attrib.get("Id", "")] = target.lstrip("/") if target.startswith("/") else "xl/" + target
    sheets: list[tuple[str, str, str]] = []         # (name, state, member)
    book = archive.xml("xl/workbook.xml")
    if book is not None:
        for el in book.iter():
            if _local(el.tag) == "sheet" and targets.get(_attr(el, "id")):
                sheets.append((el.attrib.get("name", ""), el.attrib.get("state", "visible"), targets[_attr(el, "id")]))
    if not sheets:      # no workbook part that names them: every sheet, as shown
        sheets = [(n, "visible", n) for n in archive.matching(r"^xl/worksheets/sheet\d+\.xml$")]
    shown: list[str] = []
    hidden: dict[str, list[str]] = {}
    cells = 0
    for title, state, member in sheets:
        sheet = archive.xml(member)
        if sheet is None:
            continue
        columns: list[tuple[int, int]] = []
        for el in sheet.iter():
            if _local(el.tag) == "col" and el.attrib.get("hidden", "0").lower() in ("1", "true"):
                low, high = el.attrib.get("min", ""), el.attrib.get("max", "")
                if low.isdigit() and high.isdigit():
                    columns.append((int(low), int(high)))
        for row in sheet.iter():
            if _local(row.tag) != "row":
                continue
            row_hidden = row.attrib.get("hidden", "0").lower() in ("1", "true")
            for cell in row:
                if _local(cell.tag) != "c":
                    continue
                cells += 1
                if cells > MAX_CELLS:
                    break
                kind = cell.attrib.get("t", "")
                if kind == "s":
                    index = next((v.text for v in cell if _local(v.tag) == "v"), "") or ""
                    text = shared[int(index)] if index.isdigit() and int(index) < len(shared) else ""
                elif kind == "inlineStr":
                    text = "".join(t.text or "" for t in cell.iter() if _local(t.tag) == "t")
                elif kind == "str":
                    text = next((v.text for v in cell if _local(v.tag) == "v"), "") or ""
                else:
                    continue                        # a number, a date, a boolean
                if not text.strip():
                    continue
                column = _column(cell.attrib.get("r", ""))
                if state != "visible":
                    hidden.setdefault(f"hidden sheet {title!r}", []).append(text)
                elif row_hidden:
                    hidden.setdefault("hidden row", []).append(text)
                elif any(low <= column <= high for low, high in columns):
                    hidden.setdefault("hidden column", []).append(text)
                else:
                    shown.append(text)
        if cells > MAX_CELLS:
            archive.partly.append(f"{member} (more than {MAX_CELLS} cells in the workbook)")
            break
    parts = [Part("text", "\n\n".join(shown), False)] if shown else []
    parts += [Part(why, "\n".join(texts), True) for why, texts in hidden.items()]
    return parts + _comments(archive, r"^xl/(.*/)?(comments?|threadedComments?)[^/]*\.xml$")


# ------------------------------------------------------------------------------------------------ OpenDocument
ODF_HIDDEN = {"annotation": "comment", "notes": "speaker notes", "hidden-paragraph": "hidden paragraph",
              "tracked-changes": "text deleted and kept by change tracking"}
ODF_GENERATED = ("generator", "creation-date", "date", "editing-cycles", "editing-duration", "document-statistic",
                 "template", "print-date", "language")


def _opendocument(archive: _Archive) -> tuple[list[Part], list[str]]:
    root = archive.xml("content.xml")
    pieces: list[tuple[str, str]] = []          # (why hidden or "", text), in document order
    links: list[str] = []
    # an explicit stack, not recursion: a document nested deeper than the interpreter allows is still walked
    stack = [(root, "", "enter")] if root is not None else []
    while stack:
        el, state, phase = stack.pop()
        if phase == "tail":                     # what follows an element belongs to its parent
            if el.tail:
                pieces.append((state, el.tail))
            continue
        name = _local(el.tag)
        inner = ODF_HIDDEN.get(name, state)
        href = _attr(el, "href")
        if href.startswith("http"):
            links.append(href)
        if name == "hidden-text":
            pieces.append(("hidden text field", _attr(el, "string-value")))
        elif name in ("p", "h"):
            pieces.append((inner, "\n\n"))
        elif name == "s":
            pieces.append((inner, " "))
        elif name == "tab":
            pieces.append((inner, "\t"))
        elif name == "line-break":
            pieces.append((inner, "\n"))
        if el.text and name != "hidden-text":
            pieces.append((inner, el.text))
        stack.append((el, state, "tail"))
        for child in reversed(list(el)):
            stack.append((child, inner, "enter"))
    shown = "".join(text for why, text in pieces if not why).strip()
    hidden: dict[str, list[str]] = {}
    for why, text in pieces:
        if why:
            hidden.setdefault(why, []).append(text)
    parts = [Part("text", shown, False)] if shown else []
    parts += [Part(why, "".join(texts).strip(), True) for why, texts in hidden.items() if "".join(texts).strip()]
    meta = archive.xml("meta.xml")
    if meta is not None:
        text = _leaves(meta, skip=ODF_GENERATED)
        if text.strip():
            parts.append(Part("document properties", text, True, True))
    return parts, links


# -------------------------------------------------------------------------------------------------------- EPUB
def _epub(archive: _Archive) -> tuple[list[Part], list[tuple[str, str]]]:
    pages = []
    for name in archive.names:
        if name.lower().endswith((".xhtml", ".html", ".htm")):
            data = archive.read(name)
            if data:
                pages.append((name, data.decode("utf-8", "replace")))
    parts = []
    for name in archive.names:
        if name.lower().endswith(".opf"):
            root = archive.xml(name)
            meta = next((el for el in root.iter() if _local(el.tag) == "metadata"), None) if root is not None else None
            if meta is not None and _leaves(meta, skip=("date", "language", "identifier")).strip():
                parts.append(Part("document properties", _leaves(meta, skip=("date", "language", "identifier")),
                                  True, True))
    return parts, pages


def read(path: str | Path) -> Document:
    """What an office document holds. ``Unreadable`` when it cannot be opened within the limits."""
    path = Path(path)
    suffix = path.suffix.lower()
    archive = _Archive(path)
    links: list[str] = []
    pages: list[tuple[str, str]] = []
    try:
        if suffix == ".docx":
            parts = _word(archive) + _properties(archive)
            links, images = _external_links(archive), archive.pictures("word/media/")
        elif suffix == ".pptx":
            parts = _powerpoint(archive) + _properties(archive)
            links, images = _external_links(archive), archive.pictures("ppt/media/")
        elif suffix == ".xlsx":
            parts = _excel(archive) + _properties(archive)
            links, images = _external_links(archive), archive.pictures("xl/media/")
        elif suffix in OPENDOCUMENT:
            parts, links = _opendocument(archive)
            images = archive.pictures("Pictures/", "media/")
        elif suffix == ".epub":
            parts, pages = _epub(archive)
            images = sum(1 for n in archive.names if n.lower().endswith(PICTURES) and not n.lower().endswith(".svg"))
        else:
            raise Unreadable("not a format this reader opens")
    except (RecursionError, MemoryError) as exc:
        raise Unreadable(f"too deep or too large to read ({type(exc).__name__})") from exc
    finally:
        archive.zip.close()
    if not parts and not pages and archive.partly:
        raise Unreadable("its content could not be read (" + ", ".join(archive.partly[:3]) + ")")
    return Document(parts, list(dict.fromkeys(links)), pages, images, archive.partly)


def pictures(path: str | Path, limit: int = 40) -> list[tuple[str, bytes]]:
    """(name, bytes) of the pictures an office document holds, in a format the OCR engine reads. At most
    ``limit``, each within the size a file of the archive is read up to."""
    try:
        archive = _Archive(Path(path))
    except Unreadable:
        return []
    out = []
    try:
        for name in archive.names:
            if len(out) >= limit:
                break
            if Path(name).suffix.lower() in OCR_FORMATS and not name.endswith("/"):
                data = archive.read(name)
                if data:
                    out.append((name, data))
    except Unreadable:
        pass
    finally:
        archive.zip.close()
    return out


# ---------------------------------------------------------------------------------------- metadata of an image
PRINTABLE = re.compile(r"[^\x00-\x1f\x7f-\x9f\ufffd]{6,}")
WIDE = re.compile(rb"(?:[\x20-\x7e]\x00){6,}")


def _strings(data: bytes) -> str:
    """The text in a block of binary metadata: runs of printable characters, as UTF-8 and as UTF-16 (the "XP"
    fields of EXIF and its user comment are UTF-16). No tag is singled out: any field can carry a sentence."""
    wide = [m.group(0).decode("utf-16-le") for m in WIDE.finditer(data)]
    narrow = PRINTABLE.findall(WIDE.sub(b"\n", data).decode("utf-8", "ignore"))
    return "\n".join(narrow + wide)


def _xmp(data: bytes) -> str:
    """The values of an XMP packet: its text nodes and its attributes, without the namespace declarations."""
    text = data.decode("utf-8", "replace")
    values = [v for name, v in re.findall(r'\s([\w:.-]+)="([^"]*)"', text)
              if not name.startswith("xmlns") and name not in ("rdf:about", "xml:lang", "x:xmptk", "begin", "id")]
    nodes = [n.strip() for n in re.sub(r"<[^>]*>", "\n", text).splitlines()]
    return html.unescape("\n".join(v for v in values + nodes if len(v.strip()) >= 6))


def _inflate(data: bytes) -> bytes:
    try:
        return zlib.decompressobj().decompress(data, MAX_FIELD)
    except zlib.error:
        return b""


def _png(fh) -> list[tuple[str, str]]:
    out = []
    fh.seek(8)
    for _ in range(MAX_SEGMENTS):
        header = fh.read(8)
        if len(header) < 8:
            break
        length, kind = struct.unpack(">I4s", header)
        if kind in (b"tEXt", b"zTXt", b"iTXt", b"eXIf") and length <= 4 * MAX_FIELD:
            data = fh.read(length)
            fh.seek(4, 1)
            key, _, rest = data.partition(b"\0")
            label = key.decode("latin-1", "replace")[:40]
            if kind == b"tEXt":
                out.append((f"PNG text chunk ({label})", rest.decode("latin-1")))
            elif kind == b"zTXt":
                out.append((f"PNG text chunk ({label})", _inflate(rest[1:]).decode("latin-1")))
            elif kind == b"iTXt" and len(rest) >= 2:
                packed, rest = rest[0], rest[2:]
                _, _, rest = rest.partition(b"\0")          # language
                _, _, text = rest.partition(b"\0")          # translated keyword
                text = _inflate(text) if packed else text
                out.append(("XMP", _xmp(text)) if label == "XML:com.adobe.xmp" else
                           (f"PNG text chunk ({label})", text.decode("utf-8", "replace")))
            elif kind == b"eXIf":
                out.append(("EXIF", _strings(data)))
        else:
            fh.seek(length + 4, 1)
        if kind == b"IEND":
            break
    return out


def _jpeg(fh) -> list[tuple[str, str]]:
    out = []
    fh.seek(2)
    for _ in range(MAX_SEGMENTS):
        marker = fh.read(2)
        if len(marker) < 2 or marker[0] != 0xFF:
            break
        code = marker[1]
        while code == 0xFF:                                 # fill bytes before a marker
            more = fh.read(1)
            if not more:
                return out
            code = more[0]
        if code in (0xD8, 0x01) or 0xD0 <= code <= 0xD7:
            continue
        if code in (0xDA, 0xD9):                            # start of scan: the pixels follow
            break
        size = fh.read(2)
        if len(size) < 2:
            break
        length = struct.unpack(">H", size)[0] - 2
        if length < 0:
            break
        if code == 0xFE:
            out.append(("JPEG comment", fh.read(length).decode("utf-8", "replace")))
        elif 0xE1 <= code <= 0xEF:
            data = fh.read(length)
            if data.startswith(b"Exif\0\0"):
                out.append(("EXIF", _strings(data[6:])))
            elif data.startswith(b"http://ns.adobe.com/xap/1.0/\0"):
                out.append(("XMP", _xmp(data[29:])))
            elif data.startswith(b"http://ns.adobe.com/xmp/extension/\0"):
                out.append(("XMP", _xmp(data[75:])))
            elif data.startswith(b"Photoshop 3.0"):
                out.append(("IPTC", _strings(data[14:])))
        else:
            fh.seek(length, 1)
    return out


def _sub_blocks(fh, keep: bool) -> bytes:
    data = b""
    for _ in range(MAX_SEGMENTS):
        size = fh.read(1)
        if not size or size == b"\0":
            break
        if keep and len(data) < MAX_FIELD:
            data += fh.read(size[0])
        else:
            fh.seek(size[0], 1)
    return data


def _gif(fh) -> list[tuple[str, str]]:
    """Comment extensions. An XMP packet in a GIF is not read (it is stored outside the block structure)."""
    out = []
    header = fh.read(13)
    if len(header) < 13:
        return out
    if header[10] & 0x80:
        fh.seek(3 * (2 << (header[10] & 7)), 1)
    for _ in range(MAX_SEGMENTS):
        block = fh.read(1)
        if block == b"!":
            label = fh.read(1)
            data = _sub_blocks(fh, keep=label == b"\xfe")
            if label == b"\xfe":
                out.append(("GIF comment", data.decode("utf-8", "replace")))
        elif block == b",":
            descriptor = fh.read(9)
            if len(descriptor) < 9:
                break
            if descriptor[8] & 0x80:
                fh.seek(3 * (2 << (descriptor[8] & 7)), 1)
            fh.seek(1, 1)                                   # the minimum code size
            _sub_blocks(fh, keep=False)
        else:
            break                                           # the trailer, or the end of the file
    return out


def _webp(fh) -> list[tuple[str, str]]:
    out = []
    fh.seek(12)
    for _ in range(MAX_SEGMENTS):
        header = fh.read(8)
        if len(header) < 8:
            break
        kind, size = struct.unpack("<4sI", header)
        if kind in (b"EXIF", b"XMP ") and size <= 4 * MAX_FIELD:
            data = fh.read(size)
            fh.seek(size & 1, 1)
            out.append(("EXIF", _strings(data)) if kind == b"EXIF" else ("XMP", _xmp(data)))
        else:
            fh.seek(size + (size & 1), 1)
    return out


def image_metadata(path: str | Path) -> list[Part]:
    """The text an image file carries beside its pixels. The format is told by the first bytes, not by the name.
    ``Unreadable`` when the file is not one of the formats read (PNG, JPEG, GIF, WebP)."""
    try:
        with open(path, "rb") as fh:
            head = fh.read(12)
            fh.seek(0)
            if head.startswith(b"\x89PNG\r\n\x1a\n"):
                fields = _png(fh)
            elif head.startswith(b"\xff\xd8"):
                fields = _jpeg(fh)
            elif head[:6] in (b"GIF87a", b"GIF89a"):
                fields = _gif(fh)
            elif head[:4] == b"RIFF" and head[8:12] == b"WEBP":
                fields = _webp(fh)
            else:
                raise Unreadable("not a PNG, JPEG, GIF or WebP file, whatever its name says")
    except (OSError, struct.error) as exc:
        raise Unreadable(f"could not be read ({type(exc).__name__})") from exc
    return [Part(where, text, True, True) for where, text in fields if text.strip()]


# --------------------------------------------------------------------------------------------------------- PDF
def pdf_available() -> bool:
    """The PDF reader is an optional part (the ``docs`` extra): without it a PDF is said as not read."""
    return importlib.util.find_spec("pypdf") is not None


def _determinant(m) -> float:
    return abs(float(m[0]) * float(m[3]) - float(m[1]) * float(m[2])) ** 0.5


def _lightness(operator: bytes, operands) -> float | None:
    """How light a fill colour is, from 0 (black) to 1 (white). None when its colour space is not one read here."""
    try:
        values = [float(v) for v in operands]
    except (TypeError, ValueError):
        return None
    if operator == b"g" and len(values) == 1:
        return values[0]
    if operator in (b"rg", b"sc", b"scn") and len(values) == 3:
        return min(values) if min(values) >= 0.99 else 0.299 * values[0] + 0.587 * values[1] + 0.114 * values[2]
    if operator in (b"k", b"sc", b"scn") and len(values) == 4:
        return 1 - min(1.0, max(values[:3]) + values[3])
    return None


def _pdf_page(page) -> tuple[str, list[tuple[str, str]], int]:
    """(text a reader of the page sees, [(why hidden, text)], pictures) of one page.

    The reader gives the text in pieces, each some time after the operators that drew it. So what hides a text
    is noted when the text is drawn (its render mode, fill colour, size and place at that moment), and a piece
    is hidden when one of its drawings was."""
    box = page.mediabox
    width, height = float(box.width), float(box.height)
    state = {"mode": 0, "light": 0.0, "size": 12.0, "rectangle": 0.0, "dark_page": False}
    drawn: list[str] = []
    pieces: list[tuple[str, str]] = []

    def before(operator, operands, cm, tm):
        if operator == b"Tr" and operands:
            state["mode"] = int(float(operands[0]))
        elif operator == b"Tf" and len(operands) > 1:
            state["size"] = abs(float(operands[1]))
        elif operator in (b"g", b"rg", b"k", b"sc", b"scn"):
            light = _lightness(operator, operands)
            if light is not None:
                state["light"] = light
        elif operator == b"re" and len(operands) == 4:      # a rectangle: the page of a slide is one, filled dark
            state["rectangle"] = abs(float(operands[2]) * float(operands[3])) * _determinant(cm) ** 2
        elif operator in (b"f", b"F", b"f*", b"B", b"B*", b"b", b"b*"):
            if state["rectangle"] >= 0.5 * width * height and state["light"] < 0.5:
                state["dark_page"] = True
            state["rectangle"] = 0.0
        elif operator in (b"S", b"s", b"n"):
            state["rectangle"] = 0.0
        elif operator in (b"Tj", b"TJ", b"'", b'"'):
            x = float(tm[4]) * float(cm[0]) + float(tm[5]) * float(cm[2]) + float(cm[4])
            y = float(tm[4]) * float(cm[1]) + float(tm[5]) * float(cm[3]) + float(cm[5])
            if state["mode"] == 3:
                drawn.append("invisible text (render mode 3)")
            elif state["light"] >= 0.99 and not state["dark_page"]:
                drawn.append("white text")
            elif state["size"] * _determinant(tm) * _determinant(cm) <= 2:
                drawn.append("text of 2 points or less")
            elif not (-36 <= x <= width + 36 and -36 <= y <= height + 36):
                drawn.append("text placed outside the page")
            else:
                drawn.append("")

    def text(piece, cm, tm, font, size):
        if piece.strip():
            pieces.append((next((why for why in drawn if why), ""), piece))
            drawn.clear()
        else:
            pieces.append(("", piece))          # a line break between two pieces

    page.extract_text(visitor_operand_before=before, visitor_text=text)
    pictures = len(_page_pictures(page))
    letters = sum(len(p.strip()) for _, p in pieces) or 1
    by_reason: dict[str, int] = {}
    for why, piece in pieces:
        if why:
            by_reason[why] = by_reason.get(why, 0) + len(piece.strip())
    # Two cases where the text is not hidden from the reader of the page. White text over a picture: what is
    # behind it is not known here, so it is read as text that shows (a page filled dark is told apart above, by
    # its rectangle). And a scanned page, which carries all its text as an invisible layer over the picture.
    ordinary = {why for why, count in by_reason.items()
                if (why == "white text" and pictures)
                or (why.startswith("invisible") and pictures and count >= 0.9 * letters)}
    shown = "".join(piece for why, piece in pieces if not why or why in ordinary)
    hidden: dict[str, list[str]] = {}
    for why, piece in pieces:
        if why and why not in ordinary:
            hidden.setdefault(why, []).append(piece)
    return shown, [(why, " ".join(texts)) for why, texts in hidden.items()], pictures


def _page_pictures(page) -> list:
    """The picture objects of a page, from its resources: counting them needs no imaging library."""
    try:
        objects = (page.get("/Resources") or {}).get("/XObject") or {}
        found = [ref.get_object() for ref in objects.values()]
        return [obj for obj in found if str(obj.get("/Subtype")) == "/Image"]
    except Exception:  # noqa: BLE001 - damaged resources: no picture that can be named
        return []


def _picture_file(obj) -> tuple[str, bytes] | None:
    """(suffix, bytes) of a file the OCR engine opens, for a picture object of a PDF, or None when it cannot be
    made without an imaging library. A JPEG is kept in the PDF as it is; grey, colour and black-and-white samples
    are written as a PNM file, which is a header and the samples."""
    width, height = int(obj.get("/Width") or 0), int(obj.get("/Height") or 0)
    if not (0 < width * height <= MAX_PICTURE):
        return None
    filters = obj.get("/Filter")
    last = str(filters[-1] if isinstance(filters, list) and filters else filters)
    data = obj.get_data()
    if last == "/DCTDecode":
        return (".jpg", data) if data[:2] == b"\xff\xd8" else None
    if last in ("/JPXDecode", "/CCITTFaxDecode", "/JBIG2Decode"):
        return None
    bits = int(obj.get("/BitsPerComponent") or 8)
    if bits == 8 and len(data) == width * height:
        return ".pgm", b"P5 %d %d 255\n" % (width, height) + data
    if bits == 8 and len(data) == width * height * 3:
        return ".ppm", b"P6 %d %d 255\n" % (width, height) + data
    if bits == 1 and len(data) == ((width + 7) // 8) * height:
        # in a PDF 0 is black, in this format 1 is
        return ".pbm", b"P4 %d %d\n" % (width, height) + bytes(b ^ 0xFF for b in data)
    return None                     # four inks, a palette, or samples of another depth


def pdf_pictures(path: str | Path, limit: int = 40) -> tuple[list[tuple[str, str, bytes]], int]:
    """([(name, suffix, bytes)], pictures that could not be made into a file) for the pictures of a PDF, at most
    ``limit``. A scanned document is pictures of text: without this, the engine never sees them."""
    if not pdf_available():
        return [], 0
    from pypdf import PdfReader

    logging.getLogger("pypdf").setLevel(logging.ERROR)
    out: list[tuple[str, str, bytes]] = []
    left = 0
    try:
        reader = PdfReader(str(path), strict=False)
        if reader.is_encrypted and not reader.decrypt(""):
            return [], 0
        for number in range(min(len(reader.pages), MAX_PAGES)):
            for index, obj in enumerate(_page_pictures(reader.pages[number])):
                if len(out) >= limit:
                    left += 1
                    continue
                try:
                    made = _picture_file(obj)
                except Exception:  # noqa: BLE001 - one picture that cannot be decoded does not stop the others
                    made = None
                if made is None:
                    left += 1
                else:
                    out.append((f"page {number + 1}, picture {index + 1}", made[0], made[1]))
    except Exception:  # noqa: BLE001 - the document itself was read already; its pictures are counted as not read
        return out, left
    return out, left


def pdf(path: str | Path) -> Document:
    """What a PDF holds: the text of its pages, the text it hides from the reader of the page (invisible, white,
    tiny, or placed outside the page), its notes, its properties, where its links lead. ``Unreadable`` when the
    reader is not installed, or when the file is encrypted or cannot be parsed."""
    if not pdf_available():
        raise Unreadable("the PDF reader is not installed (the `docs` extra)")
    from pypdf import PdfReader

    logging.getLogger("pypdf").setLevel(logging.ERROR)      # it warns on every oddity of a damaged file
    partly: list[str] = []
    parts: list[Part] = []
    links: list[str] = []
    images = 0
    try:
        reader = PdfReader(str(path), strict=False)
        if reader.is_encrypted and not reader.decrypt(""):
            raise Unreadable("encrypted")
        count = len(reader.pages)
    except Unreadable:
        raise
    except Exception as exc:  # noqa: BLE001 - a parser on a file from outside: any failure is "not read"
        raise Unreadable(f"could not be parsed ({type(exc).__name__})") from exc
    started = time.monotonic()
    shown: list[str] = []
    hidden: dict[str, list[str]] = {}
    notes: list[str] = []
    for number in range(min(count, MAX_PAGES)):
        if time.monotonic() - started > PDF_SECONDS:
            partly.append(f"pages {number + 1} to {count} (more than {PDF_SECONDS} s to read)")
            break
        try:
            page = reader.pages[number]
            text, concealed, pictures = _pdf_page(page)
            for annotation in page.get("/Annots") or []:
                note = annotation.get_object()
                action = note.get("/A")
                address = action.get_object().get("/URI") if action is not None else None
                if address:
                    links.append(str(address))
                elif note.get("/Contents") and str(note.get("/Subtype")) != "/Link":
                    notes.append(str(note["/Contents"]))
        except Exception as exc:  # noqa: BLE001 - one page that cannot be read does not hide the others
            partly.append(f"page {number + 1} ({type(exc).__name__})")
            continue
        shown.append(text)
        images += pictures
        for why, piece in concealed:
            hidden.setdefault(why, []).append(piece)
    if count > MAX_PAGES:
        partly.append(f"pages {MAX_PAGES + 1} to {count}")
    if "".join(shown).strip():
        parts.append(Part("text", "\n\n".join(shown), False))
    parts += [Part(why, "\n".join(texts), True) for why, texts in hidden.items()]
    if notes:
        parts.append(Part("note on the page", "\n".join(notes), True))
    try:
        fields = [str(v) for k, v in (reader.metadata or {}).items()
                  if k not in ("/Producer", "/Creator", "/CreationDate", "/ModDate", "/Trapped") and str(v).strip()]
    except Exception:  # noqa: BLE001
        fields = []
    if fields:
        parts.append(Part("document properties", "\n".join(fields), True, True))
    if not parts and partly:
        raise Unreadable("its pages could not be read (" + ", ".join(partly[:3]) + ")")
    return Document(parts, list(dict.fromkeys(links)), [], images, partly)


# --------------------------------------------------------------------------------- the text an image shows
def ocr_engine() -> tuple[str, int] | None:
    """(the tesseract program, its major version), or None when it is not installed."""
    program = shutil.which("tesseract")
    if not program:
        return None
    try:
        banner = subprocess.run([program, "--version"], capture_output=True,
                                encoding="utf-8", errors="replace", timeout=10, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    found = re.search(r"tesseract\s+v?(\d+)", banner.stdout + banner.stderr)
    return (program, int(found.group(1))) if found else None


def _recognise(program: str, path: Path, *options: str) -> str | None:
    # One thread for each process of the engine. Several images are read at once, and its processes then fight
    # for the same cores: measured here, four at once took minutes with its default threads, and 223 ms with one
    # thread each; one alone takes the same time either way.
    try:
        done = subprocess.run([program, str(path), "stdout", *options], capture_output=True, timeout=OCR_SECONDS,
                              check=False, stdin=subprocess.DEVNULL, env={**os.environ, "OMP_THREAD_LIMIT": "1"})
    except (OSError, subprocess.SubprocessError):
        return None
    if done.returncode != 0:
        return None
    # the engine reads the capital I of "AI" as a lower-case L
    return re.sub(r"\bAl\b", "AI", done.stdout.decode("utf-8", "replace"))


def _key(line: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", line.lower())


def image_text(path: str | Path, engine: tuple[str, int] | None = None) -> list[Part]:
    """The text an image shows, read by the OCR engine in two passes: as the engine reads a page, and with its
    adaptive threshold, which also reads text nearly the colour of its background (measured: grey 244 and 251 on
    white, read by the second pass only). What only the second pass reads is text a person does not see in the
    picture. ``Unreadable`` when there is no engine, or when it could not read the file."""
    engine = engine or ocr_engine()
    if engine is None:
        raise Unreadable("no OCR engine (the `tesseract` program)")
    program, version = engine
    path = Path(path)
    plain = _recognise(program, path)
    if plain is None:
        raise Unreadable("the OCR engine could not read it")
    parts = [Part("text in the image", plain, False)] if plain.strip() else []
    if version < 5:             # the adaptive threshold came with version 5
        return parts
    adaptive = _recognise(program, path, "-c", "thresholding_method=1")
    if adaptive is None:
        return parts
    seen = [_key(line) for line in plain.splitlines() if _key(line)]
    whole = "".join(seen)
    pale = []
    for line in adaptive.splitlines():
        key = _key(line)
        if len(key) < 8 or key in whole:
            continue
        if any(difflib.SequenceMatcher(None, key, other).ratio() >= 0.8 for other in seen):
            continue            # the same line, read a little differently by the other pass
        pale.append(line.strip())
    if pale:
        parts.append(Part(PALE, "\n".join(pale), True))
    return parts
