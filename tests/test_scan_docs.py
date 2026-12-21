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
    assert docs.parse(scan_docs.scan([D / "clean"])) == []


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
    by = {(f.resource.rsplit("/", 1)[1], f.rule_id): f.severity.label for f in docs.parse(inv)}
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
