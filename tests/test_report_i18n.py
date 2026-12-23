"""The report in another language (#419): what the report itself says is translated, what a scanner wrote is not,
and nothing is left in English by oversight."""
import ast
import json
import re
from pathlib import Path

import pytest

from aisec.cli import main
from aisec.core.drift import DriftReport
from aisec.core.models import Finding, Severity
from aisec.core.triage import TriageAgent
from aisec.exports import i18n
from aisec.exports.report import ReportingAgent
from aisec.remediations.proposals import RemediationAgent

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"
MODULES = ("aisec/exports/report.py", "aisec/exports/trends.py", "aisec/exports/convergence.py",
           "aisec/exports/dashboard.py")
MARKS = re.compile(r"\{\w+\}|</?\w+>|\*\*|`")


def _sentences() -> set[str]:
    """Every sentence the code asks for: the first argument of each ``w("...")``, the names of the severity levels
    and the note of a translated report."""
    found = {"critical", "high", "medium", "low", "info", i18n.NOT_TRANSLATED}
    for module in MODULES:
        for node in ast.walk(ast.parse((ROOT / module).read_text())):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "w" and node.args:
                assert isinstance(node.args[0], ast.Constant), f"{module}:{node.lineno}: w() takes the sentence itself"
                found.add(node.args[0].value)
    return found


def test_the_french_file_holds_every_sentence_of_the_report_and_no_other():
    french = json.loads((ROOT / "aisec" / "data" / "report_fr.json").read_text(encoding="utf-8"))
    assert set(french) == _sentences()
    # a translation keeps the places of the values and the marks of emphasis of its sentence
    for english, translated in french.items():
        assert sorted(MARKS.findall(english)) == sorted(MARKS.findall(translated)), english
        assert translated.strip() == translated and translated


def _everything(lang: str):
    """A report with every section it can have."""
    findings = [
        Finding(source="trivy", rule_id="CVE-2021-44228", title="log4j-core: Log4Shell", severity=Severity.CRITICAL,
                resource="log4j-core@2.14.1", category="sca", fix_available=True, description="Remote code execution."),
        Finding(source="prowler", rule_id="s3_bucket_public_access", title="Bucket open to everyone",
                severity=Severity.HIGH, resource="arn:aws:s3:::customer-exports", category="storage", public=True),
        Finding(source="semgrep", rule_id="sql", title="Possible SQL query built by hand", severity=Severity.MEDIUM,
                resource="app/db.py", category="sast"),
        Finding(source="garak", rule_id="promptinject", title="Prompt injection succeeded", severity=Severity.HIGH,
                resource="lab-helpbot", category="ai", tags=["ai"]),
    ]
    ranked = TriageAgent().run(findings)
    proposals = RemediationAgent().run(ranked)
    agent = ReportingAgent(lang=lang)
    drift = DriftReport(previous_run=1, new={findings[0].fingerprint}, persisting={f.fingerprint for f in findings[1:]})
    not_covered = dict(
        collectors=[{"name": "recon-k8s", "kind": "recon-k8s", "failing": True, "failures": 2, "failing_since": 1,
                     "last_ok": None, "error": "connection refused"}],
        unread=["scans/missing.json: no such file"],
        still_open=[{"origin": "promptfoo.json", "last_run": 1, "severity": "high", "title": "canary leak",
                     "resource": "lab-helpbot", "source": "promptfoo"}] * 30)
    trends = {"points": [{"run": 1, "date": "2026-12-22", "critical": 1, "high": 2, "medium": 1, "low": 0, "new": None,
                          "resolved": None},
                         {"run": 2, "date": "2026-12-23", "critical": 1, "high": 2, "medium": 1, "low": 1, "new": 1,
                          "resolved": 0}], "mttr": {"P0": {"resolved": 1, "median_days": 2.0}}}
    return agent, agent.markdown(ranked, drift, proposals, 2, **not_covered), agent.html(
        ranked, drift, proposals, 2, trends, **not_covered)


def test_a_french_report_leaves_nothing_of_its_own_in_english():
    agent, markdown, html = _everything("fr")
    assert agent.words.missing == set()                       # every sentence asked for is in the French file
    assert '<html lang="fr">' in html and "Rapport de sécurité - exécution 2" in html
    assert "# Rapport de sécurité - exécution 2" in markdown and "## Synthèse" in markdown
    # what it does not translate is said, under the title, in both
    note = "Le texte des constats (titre, description, raisons de la priorité, correction) est écrit en anglais"
    assert note in html and note in markdown
    for english in ("Executive summary", "Act now", "Other findings", "Waiting for approval", "Still open",
                    "Not tested", "Not read", "Trends", "Resource:", "Why this priority", ">Severity<", "Contents"):
        assert english not in html, english
    for french in ("Critique", "Élevée", "Toujours ouverts", "Non testé", "Non lu", "Tendances", "À traiter maintenant",
                   "Pourquoi cette priorité", "En attente d'approbation", "Sommaire", "Délai de résolution"):
        assert french in html, french
    # the level a machine reads stays the English word: the class of a badge, never its text
    assert '<span class="sev critical">critique</span>' in html and '<div class="tile high">' in html
    # the text of a finding is shown as it was written
    assert "log4j-core: Log4Shell" in html and "Bucket open to everyone" in markdown


def test_an_english_report_says_what_it_said():
    agent, markdown, html = _everything("en")
    assert agent.words.missing == set() and agent.words.note == ""
    for line in ("# Security report - run 2", "## Executive summary", "| Critical | High | Medium | Low | Info | Total |",
                 "- Drift since run 1: **1 new**, 0 resolved, 3 persisting.", "## Not tested: collectors that did not run",
                 "## Not read: inputs that could not be read", "## Still open: findings this run did not read again",
                 "## Act now (P0 / P1)"):
        assert line in markdown.splitlines(), line
    assert '<html lang="en">' in html and "is written in English by the rules" not in html
    assert '<span class="sev critical">critical</span>' in html


@pytest.mark.parametrize("lang", ["en", "fr"])
def test_what_a_scanner_wrote_is_shown_as_text_in_both_languages(lang):
    hostile = Finding(source="semgrep", rule_id="x</code><script>alert(1)</script>",
                      title='<script>alert("pwned")</script> SQL injection', severity=Severity.CRITICAL,
                      resource='app.php"><img src=x onerror=alert(1)>', location="</td></tr><tr><td>fake",
                      description="</style><style>body{display:none}</style>", category="sast")
    ranked = TriageAgent().run([hostile])
    html = ReportingAgent(lang=lang).html(ranked, DriftReport(previous_run=1, new={hostile.fingerprint}),
                                          RemediationAgent().run(ranked), 7)
    assert not re.search(r"<(script|img|a)\b", html, re.I) and not re.search(r"<[a-z][^>]*\bon[a-z]+\s*=", html, re.I)
    assert not re.search(r"\b(src|href)\s*=", html.replace("img src=x", ""), re.I)      # no link, nothing fetched
    assert "&lt;script&gt;alert(&quot;pwned&quot;)&lt;/script&gt;" in html and html.count("<style>") == 1
    # a severity a scanner would invent does not become the class of an element
    from aisec.exports.report import _badge

    assert _badge('x" onmouseover="alert(1)', ReportingAgent(lang=lang).words) == (
        '<span class="sev info">x&quot; onmouseover=&quot;alert(1)</span>')


def test_the_language_is_chosen_on_the_command_line_or_in_the_environment(tmp_path, monkeypatch):
    with pytest.raises(ValueError, match="the report is written in en or fr, not 'de'"):
        i18n.Words("de")
    assert i18n.Words(None).lang == "en" and i18n.Words("FR").lang == "fr"
    out = tmp_path / "out"
    assert main(["run", "-i", str(FIXTURES / "trivy.json"), "--kb", str(tmp_path / "kb.db"), "--out", str(out),
                 "--report-lang", "fr"]) in (0, 1)
    assert '<html lang="fr">' in (out / "latest-report.html").read_text(encoding="utf-8")
    assert (out / "latest-report.md").read_text(encoding="utf-8").startswith("# Rapport de sécurité - exécution 1")
    monkeypatch.setenv("AISEC_REPORT_LANG", "fr")
    other = tmp_path / "other"
    assert main(["run", "-i", str(FIXTURES / "trivy.json"), "--kb", str(tmp_path / "kb2.db"), "--out", str(other)]) in (0, 1)
    assert '<html lang="fr">' in (other / "latest-report.html").read_text(encoding="utf-8")
    monkeypatch.delenv("AISEC_REPORT_LANG")
    plain = tmp_path / "plain"
    assert main(["run", "-i", str(FIXTURES / "trivy.json"), "--kb", str(tmp_path / "kb3.db"), "--out", str(plain)]) in (0, 1)
    assert '<html lang="en">' in (plain / "latest-report.html").read_text(encoding="utf-8")       # English by default
