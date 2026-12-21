"""Accepted risks as code (.aisec/accepted.yaml)."""
import json
from datetime import date

import pytest
from conftest import FIXTURES

from aisec.ai import scan_docs
from aisec.core import accepted
from aisec.core.kb import KnowledgeBase
from aisec.core.models import Finding, Severity
from aisec.orchestrator import Config, Orchestrator

ROOT = FIXTURES.parents[1]


def _f(rule="doc-visible-injection", resource="docs/GUIDE.md", cves=None):
    return Finding(source="docs-scan", rule_id=rule, title=rule, severity=Severity.MEDIUM, resource=resource,
                   cves=cves or [])


def _file(tmp_path, entries):
    path = tmp_path / "accepted.yaml"
    path.write_text(json.dumps({"accepted": entries}))       # JSON is valid YAML
    return path


def test_matching_expiry_and_kev(tmp_path):
    entries = accepted.load(_file(tmp_path, [
        {"rule": "doc-visible-injection", "resource": "docs/*.md", "reason": "quoted examples", "by": "wens"},
        {"rule": "^cve-", "resource": "pkg@*", "reason": "not reachable", "by": "wens", "until": "2026-01-01"},
        {"rule": "CVE-2021-44228", "resource": "log4j*", "reason": "not reachable", "by": "wens"}]))
    found, expired = accepted.apply([_f(), _f(resource="src/app.md"), _f("cve-x", "pkg@1"),
                                     _f("CVE-2021-44228", "log4j-core@2.14.1", ["CVE-2021-44228"])],
                                    entries, today=date(2026, 12, 20), is_kev=lambda c: "CVE-2021-44228" in c)
    assert [f.resource for f in found] == ["docs/GUIDE.md"]               # glob on the resource
    assert [e.rule for e in expired] == ["^cve-"]                        # expired: no longer applies
    assert found[0].raw["accepted"] == {"reason": "quoted examples", "by": "wens", "until": None}


@pytest.mark.parametrize("entry, error", [
    ({"rule": "x", "resource": "y", "by": "wens"}, "misses reason"),
    ({"rule": "^.*", "resource": "y", "reason": "r", "by": "wens"}, "accept everything"),
    ({"rule": "x", "resource": "*", "reason": "r", "by": "wens"}, "accept everything")])
def test_entries_must_be_specific_and_justified(tmp_path, entry, error):
    with pytest.raises(ValueError, match=error):
        accepted.load(_file(tmp_path, [entry]))


def test_repository_file_covers_our_own_intended_findings(tmp_path, monkeypatch):
    """The repository's .aisec/accepted.yaml accepts what our own docs and settings say on purpose (the CI scans
    from the repository root, so resources are relative paths)."""
    monkeypatch.chdir(ROOT)
    inv = tmp_path / "docs.json"
    inv.write_text(json.dumps(scan_docs.scan(["docs", "AGENTS.md"])))
    cfg = Config(kb_path=str(tmp_path / "kb.db"), out_dir=str(tmp_path / "out"), intel_dir=str(tmp_path / "intel"),
                 accepted_risks=str(ROOT / ".aisec" / "accepted.yaml"))
    kb = KnowledgeBase(cfg.kb_path)
    result = Orchestrator(cfg, kb=kb).run_cycle([inv])
    assert result.summary["total"] == 0 and result.summary["accepted_as_code"] >= 1
    statuses = {r[0] for r in kb.db.execute("SELECT status FROM findings")}
    assert statuses == {accepted.STATUS}
    cfg.accepted_risks = None                                            # remove the file: they come back
    again = Orchestrator(cfg, kb=kb).run_cycle([inv])
    assert again.summary["total"] >= 1
