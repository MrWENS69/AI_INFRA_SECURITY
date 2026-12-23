"""HTML report: self-contained, readable offline, every scanner value escaped."""
import re

from aisec.core.drift import DriftReport
from aisec.core.models import Finding, Severity
from aisec.core.triage import TriageAgent
from aisec.exports.report import ReportingAgent
from aisec.redteam import selftest
from aisec.remediations.proposals import RemediationAgent


def _report(findings):
    ranked = TriageAgent().run(findings)
    proposals = RemediationAgent().run(ranked)
    return ReportingAgent().html(ranked, DriftReport(previous_run=1, new={f.fingerprint for f in findings}), proposals, 7)


def test_hostile_values_are_escaped():
    hostile = Finding(source="semgrep", rule_id="x</code><script>alert(1)</script>",
                      title='<script>alert("pwned")</script> SQL injection', severity=Severity.CRITICAL,
                      resource='app.php"><img src=x onerror=alert(1)>', location="</td></tr><tr><td>fake",
                      description="</style><style>body{display:none}</style>", category="sast")
    html = _report([hostile])
    assert not re.search(r"<(script|img)\b", html, re.I) and not re.search(r"<[a-z][^>]*\bonerror", html, re.I)
    assert "&lt;script&gt;alert(&quot;pwned&quot;)&lt;/script&gt;" in html  # shown as text
    assert html.count("<style>") == 1 and "&lt;/style&gt;" in html  # cannot close the stylesheet


def test_self_contained_and_offline():
    html = _report([Finding(source="trivy", rule_id="CVE-2021-44228", title="log4j", severity=Severity.CRITICAL,
                            resource="log4j-core@2.14.1", category="sca", fix_available=True)])
    assert html.startswith("<!DOCTYPE html>") and "default-src 'none'" in html  # CSP: nothing external loads
    assert not re.search(r"(src|href)\s*=", html, re.I)  # no external script, style, font or image
    assert "Security report - run 7" in html and "CVE-2021-44228" in html


def test_platform_self_test_covers_the_html_report():
    leaks, details = selftest.run()
    assert leaks == [], [f.evidence for f in leaks]


def test_orchestrator_writes_it_and_the_reports_mail_can_attach_it(tmp_path, monkeypatch):
    import smtplib

    from aisec.cli import main

    sent = []

    class SMTP:
        def __init__(self, *a, **k):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *e):
            return False

        def login(self, *a):
            pass

        def send_message(self, msg):
            sent.append(msg)

    monkeypatch.setattr(smtplib, "SMTP_SSL", SMTP)
    for k, v in {"AISEC_SMTP_HOST": "smtp.example.com", "AISEC_SMTP_FROM": "aisec@example.com",
                 "AISEC_EMAIL_TO": "team@example.com", "AISEC_EMAIL_ATTACH_REPORT": "1"}.items():
        monkeypatch.setenv(k, v)
    from pathlib import Path

    fixtures = Path(__file__).resolve().parent / "fixtures"
    assert main(["run", "-i", str(fixtures / "trivy.json"), "--kb", str(tmp_path / "kb.db"),
                 "--out", str(tmp_path / "out"), "--notify"]) in (0, 1)
    assert (tmp_path / "out" / "latest-report.html").read_text().startswith("<!DOCTYPE html>")
    reports = [m for m in sent if m["Subject"].startswith("[aisec] reports:")]
    assert reports and [a.get_filename() for a in reports[0].iter_attachments()] == ["latest-report.html"]
    others = [m for m in sent if not m["Subject"].startswith("[aisec] reports:")]
    assert all(not list(m.iter_attachments()) for m in others)  # only the reports channel carries it


def test_a_proposed_policy_keeps_its_lines():
    """#422. Measured on the report of v0.5.0: the policy of a fix was shown on one line, so that it could not be
    read and what was copied from the report was not the policy. A line break is a control character, and those are
    removed from every value; a block of several lines is now escaped line by line."""
    from aisec.exports.report import _pre

    finding = Finding(source="prowler", rule_id="s3_bucket_public_access", title="Bucket open to everyone",
                      severity=Severity.CRITICAL, resource="arn:aws:s3:::customer-exports", category="storage", public=True)
    ranked = TriageAgent().run([finding])
    proposals = RemediationAgent().run(ranked)
    policy = next(p.policy for p in proposals if p.policy)
    assert policy.count("\n") > 3
    html = ReportingAgent().html(ranked, DriftReport(previous_run=1, new={finding.fingerprint}), proposals, 7)
    shown = re.search(r"<pre>(.*?)</pre>", html, re.S).group(1)
    import html as html_module

    assert html_module.unescape(shown).splitlines() == [line.rstrip("\r") for line in policy.splitlines()]
    # what is inside such a block is still shown as text, and an escape sequence does not get through
    hostile = _pre("ok\n</pre><script>alert(1)</script>\n\x1b[31mred\tend")
    assert hostile == "<pre>ok\n&lt;/pre&gt;&lt;script&gt;alert(1)&lt;/script&gt;\n[31mred    end</pre>"
    assert hostile.count("<pre>") == 1 and "\x1b" not in hostile
