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

import html
import re
import struct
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
