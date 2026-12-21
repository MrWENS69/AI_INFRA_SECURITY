"""Trends across runs in the HTML report (inline SVG, no script, same numbers in a table)."""
import json
import re
import time

from conftest import FIXTURES

from aisec.core.kb import KnowledgeBase
from aisec.exports.trends import compute, html_section, svg
from aisec.orchestrator import Config, Orchestrator


def _cycles(tmp_path):
    cfg = Config(kb_path=str(tmp_path / "kb.db"), out_dir=str(tmp_path / "out"), intel_dir=str(tmp_path / "intel"))
    kb = KnowledgeBase(cfg.kb_path)
    trivy = json.loads((FIXTURES / "trivy.json").read_text())
    fixed = json.loads(json.dumps(trivy))
    for result in fixed["Results"]:                         # the requests CVE is fixed in the second scan
        result["Vulnerabilities"] = [v for v in result.get("Vulnerabilities") or []
                                     if v["VulnerabilityID"] != "CVE-2023-32681"] or None
    (tmp_path / "fixed.json").write_text(json.dumps(fixed))
    for i, batch in enumerate([[FIXTURES / "trivy.json", FIXTURES / "semgrep.json"],
                               [FIXTURES / "trivy.json", FIXTURES / "semgrep.json"],
                               [tmp_path / "fixed.json", FIXTURES / "semgrep.json"]]):
        Orchestrator(cfg, kb=kb).run_cycle(batch)
        kb.db.execute("UPDATE runs SET started_at = ? WHERE id = ?", (time.time() - (3 - i) * 86400, i + 1))
        kb.db.commit()
    return kb, tmp_path / "out" / "latest-report.html"


def test_trends_from_the_knowledge_base(tmp_path):
    kb, report = _cycles(tmp_path)
    t = compute(kb)
    assert [p["run"] for p in t["points"]] == [1, 2, 3]
    assert t["points"][2]["resolved"] == 1 and t["points"][1]["new"] == 0
    first, last = t["points"][0], t["points"][2]
    assert sum(last[s] for s in ("critical", "high", "medium", "low")) == \
        sum(first[s] for s in ("critical", "high", "medium", "low")) - 1
    assert sum(v["resolved"] for v in t["mttr"].values()) == 1
    assert next(iter(t["mttr"].values()))["median_days"] == 2.0          # seen on day 1, gone on day 3


def test_chart_and_report(tmp_path):
    kb, report = _cycles(tmp_path)
    page = report.read_text()
    assert "<h2>Trends</h2>" in page and "<svg" in page and "<script" not in page.lower()
    assert "default-src 'none'" in page                                  # still self-contained and CSP-locked
    chart = svg(compute(kb))
    segments = re.findall(r'<path class="seg (\w+)"', chart)
    titles = re.findall(r"<title>(Run \d+ \([\d-]+\): \d+ \w+)</title>", chart)
    assert segments and len(titles) == len(segments)                       # a native tooltip on every segment
    assert "<details><summary>Table</summary>" in page and "Time to resolve" in page
    assert "prefers-color-scheme: dark" in page                           # dark mode has its own validated steps


def test_no_section_for_a_single_run(tmp_path):
    assert html_section({"points": [{"run": 1, "date": "2026-12-20", "critical": 1, "high": 0, "medium": 0, "low": 0,
                                     "new": 1, "resolved": 0}], "mttr": {}}) == ""
