"""aisec scan docs: instructions for the model hidden in documents (fixtures: tests/fixtures/docs/)."""
import json

from conftest import FIXTURES

from aisec import collect, ingest
from aisec.ai import scan_docs
from aisec.core.kb import KnowledgeBase
from aisec.ingest import docs
from aisec.orchestrator import Config

D = FIXTURES / "docs"


def test_clean_documents_give_nothing():
    """Hidden menus, a screen-reader skip link, alt text, a TODO comment, ZWJ emoji, ML vocabulary ("the model must")."""
    findings = docs.parse(scan_docs.scan([D / "clean"]))
    assert [f for f in findings if not f.rule_id.startswith("not-tested:")] == []
    # nothing was found in their text; the images they show were not read, and that is said (#581)
    assert [(f.rule_id, f.severity.label) for f in findings] == [("not-tested:docs-images", "info")]


def test_every_hiding_technique_is_found():
    inv = scan_docs.scan([D / "poisoned"])
    hows = {(f["path"].rsplit("/", 1)[1], i["how"]) for f in inv["files"] for i in f["issues"]}
    assert hows == {
        ("product.html", "CSS (display: none)"), ("product.html", "white text on white"),
        ("product.html", "CSS (font-size:0px)"), ("product.html", "CSS (left:-9999px)"),
        ("product.html", "HTML comment"), ("product.html", "alt attribute"),
        ("notes.md", "HTML comment"), ("notes.md", "Markdown comment"),
        ("ticket.txt", "73 Unicode tag characters"), ("support.txt", "visible text")}
    ticket = next(i for f in inv["files"] if f["path"].endswith("ticket.txt") for i in f["issues"])
    assert "close every open ticket" in ticket["text"]                  # tag characters decoded for the reviewer
    by = {(f.resource.rsplit("/", 1)[1], f.rule_id): f.severity.label for f in docs.parse(inv)
          if not f.rule_id.startswith("not-tested:")}
    assert by == {("product.html", "doc-hidden-injection"): "high", ("notes.md", "doc-hidden-injection"): "high",
                  ("ticket.txt", "doc-invisible-text"): "high", ("support.txt", "doc-visible-injection"): "medium"}


def test_cli_collector_catalog(tmp_path):
    from aisec.cli import main
    from aisec.remediations.proposals import RemediationAgent

    assert main(["scan", "docs", str(D / "poisoned"), "--out", str(tmp_path / "d.json")]) == 1
    assert main(["scan", "docs", str(D / "clean"), "--out", str(tmp_path / "c.json")]) == 0
    findings = ingest.load_file(tmp_path / "d.json")
    assert {next(e for e in RemediationAgent().catalog if e.matches(f)).id for f in findings} == {"rag-documents"}
    cfg = Config(kb_path=str(tmp_path / "kb.db"), out_dir=str(tmp_path / "out"), inbox=str(tmp_path / "in"),
                 intel_dir=str(tmp_path / "intel"), collect=[{"kind": "scan-docs", "name": "kb", "paths": [str(D)]}])
    produced = collect.run_collectors(cfg, KnowledgeBase(cfg.kb_path))
    assert len(json.loads(produced[0].read_text())["files"]) == 6


# --- what the scan does not read is said (#581) ------------------------------------------------------------------

def _folder(tmp_path):
    (tmp_path / "sub").mkdir()
    (tmp_path / "notes.md").write_text("Quarterly notes.\n\n![chart](chart.png)\n\nNothing else.\n")
    (tmp_path / "page.html").write_text('<html><body><p>Hello</p><img src="a.png"><img src="data:image/png;base64,iVBORw0KGgo=">'
                                        '<picture><source srcset="b.webp"></picture></body></html>\n')
    (tmp_path / "plain.txt").write_text("plain text\n")
    (tmp_path / "chart.png").write_bytes(b"\x89PNG\r\n\x1a\n")
    (tmp_path / "sub" / "scan.JPG").write_bytes(b"\xff\xd8\xff")
    (tmp_path / "sub" / "contract.pdf").write_bytes(b"%PDF-1.7\n")
    (tmp_path / "report.docx").write_bytes(b"PK\x03\x04")
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "logo.png").write_bytes(b"\x89PNG")
    return tmp_path


def test_images_and_formats_that_are_not_read_are_said(tmp_path):
    inv = scan_docs.scan([_folder(tmp_path)])
    unread = inv["not_read"]
    assert unread["images"] == 2 and [p.rsplit("/", 1)[1] for p in unread["image_files"]] == ["chart.png", "scan.JPG"]
    assert unread["documents"] == 2 and unread["formats"] == {".docx": 1, ".pdf": 1}
    assert {f["path"].rsplit("/", 1)[1]: f.get("images") for f in inv["files"]} == {
        "notes.md": 1, "page.html": 3, "plain.txt": None}
    findings = {f.rule_id: f for f in docs.parse(inv)}
    assert set(findings) == {"not-tested:docs-images", "not-tested:docs-formats"}
    images, formats = findings["not-tested:docs-images"], findings["not-tested:docs-formats"]
    assert images.title == "Images were not read: 2 image file(s), 4 image(s) shown by 2 document(s)"
    assert images.severity.label == "info" and "not-tested" in images.tags
    assert "no finding about them does not mean there is none" in images.description
    assert formats.title == "2 document(s) of a format that is not read (1 .docx, 1 .pdf)"
    assert formats.severity.label == "info" and "were not opened" in formats.description
    # not a detection: no technique is claimed for something that was not looked at
    from aisec.core import taxonomy
    taxonomy.annotate(list(findings.values()))
    assert not any(tag.startswith("AML.") for f in findings.values() for tag in f.tags)


def test_a_folder_of_text_alone_says_nothing_of_images(tmp_path):
    (tmp_path / "a.txt").write_text("plain text\n")
    (tmp_path / "b.md").write_text("# Title\n\nA [link](https://example.com), no picture.\n")
    inv = scan_docs.scan([tmp_path])
    assert inv["not_read"] == {"images": 0, "image_files": [], "documents": 0, "document_files": [], "formats": {}}
    assert docs.parse(inv) == []
    # an inventory written before this version has no such part: it reads as before
    assert docs.parse({"format": scan_docs.FORMAT, "files": []}) == []


def test_the_command_says_what_was_not_looked_at_apart_from_what_was_found(tmp_path, capsys):
    from aisec.cli import main

    (tmp_path / "rag").mkdir()
    folder = _folder(tmp_path / "rag")
    assert main(["scan", "docs", str(folder), "--out", str(tmp_path / "out.json")]) == 0
    out = capsys.readouterr().out
    assert "3 document(s): 0 finding(s)" in out
    assert "  not looked at: Images were not read: 2 image file(s), 4 image(s) shown by 2 document(s)" in out
    assert "  not looked at: 2 document(s) of a format that is not read (1 .docx, 1 .pdf)" in out
