"""The local web page (#420, step 1): it shows what the knowledge base holds, changes nothing, answers to this
machine only, and shows what a scanner wrote as text."""
import hashlib
import http.client
import re
import sqlite3
import threading
from pathlib import Path

import pytest

from aisec.cli import main
from aisec.core.kb import KnowledgeBase
from aisec.core.models import Finding, Severity
from aisec.core.triage import TriageAgent
from aisec.exports import dashboard
from aisec.exports.i18n import Words
from aisec.remediations.proposals import RemediationAgent

FIXTURES = Path(__file__).resolve().parent / "fixtures"


@pytest.fixture(scope="module")
def kb_path(tmp_path_factory):
    """A knowledge base written by two real runs on the fixtures the docs use."""
    folder = tmp_path_factory.mktemp("dashboard")
    path = folder / "kb.db"
    for inputs in (("prowler-ocsf.json", "trivy.json", "semgrep.json", "promptfoo-results.json"),
                   ("prowler-ocsf.json", "trivy.json", "semgrep.json", "snyk.json")):
        args = ["run", "--kb", str(path), "--out", str(folder / "out")]
        for name in inputs:
            args += ["-i", str(FIXTURES / name)]
        assert main(args) in (0, 1)
    return path


@pytest.fixture()
def served(kb_path):
    httpd = dashboard.server(kb_path, port=0)          # a free port
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield httpd.server_address[1]
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(5)


def _get(port: int, path: str, method: str = "GET", host: str | None = None) -> tuple[int, dict, str]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        conn.putrequest(method, path, skip_host=True)
        conn.putheader("Host", f"127.0.0.1:{port}" if host is None else host)
        if method != "GET":
            conn.putheader("Content-Length", "0")
        conn.endheaders()
        answer = conn.getresponse()
        return answer.status, dict(answer.getheaders()), answer.read().decode("utf-8")
    finally:
        conn.close()


def test_the_pages_show_what_the_knowledge_base_holds(kb_path):
    kb = KnowledgeBase.read_only(kb_path)
    w = Words("en")
    run = kb.last_run()
    assert run["id"] == 2 and run["summary"]["total"] > 0
    home = dashboard.overview(kb, w)
    for level, count in run["summary"]["by_severity"].items():
        assert f'<div class="tile {level}"><span class="num">{count}</span>' in home
    assert "Read only: nothing is changed from this page." in home
    rows = kb.open_overview()
    listed = dashboard.findings(kb, w)
    assert f"{len(rows)} open finding(s)" in listed and listed.count('<a href="/finding/') == min(len(rows), 200)
    assert [r["priority"] for r in rows] == sorted(r["priority"] for r in rows)        # the most urgent first
    # what `aisec approvals list` shows: the same proposals, in the same state
    waiting = kb.proposals("pending-approval")
    fixes = dashboard.proposals(kb, w)
    assert waiting and f"{len(waiting)} waiting for approval" in fixes
    assert all(f'<a href="/proposal/{p["id"]}">{p["id"]}</a>' in fixes for p in waiting)
    one = dashboard.proposal(kb, w, str(waiting[0]["id"]))
    assert f"aisec approvals approve {waiting[0]['id']} --by NAME" in one and "pending-approval" in one
    first = rows[0]["fingerprint"]
    detail = dashboard.finding(kb, w, first)
    assert kb.get_finding(first).rule_id in detail and "first in run" in detail
    assert f"{len(kb.events())} event(s), the latest first" in dashboard.audit(kb, w)
    # a route that is not one, an identifier that is not one
    for path in ("/nope", "/finding/", "/finding/zz", "/finding/../../etc/passwd", "/proposal/abc", "/proposal/999999",
                 "/proposal/1;drop", "//", "/findings/"):
        assert dashboard.render(kb, w, path) is None, path
    kb.close()


def test_the_server_answers_get_on_its_routes_and_nothing_else(kb_path, served):
    before = hashlib.sha256(Path(kb_path).read_bytes()).hexdigest()
    for path in ("/", "/findings", "/proposals", "/audit", "/proposal/1"):
        status, headers, body = _get(served, path)
        assert status == 200 and body.startswith("<!DOCTYPE html>"), path
        assert headers["Content-Security-Policy"].startswith("default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")
        assert headers["X-Frame-Options"] == "DENY" and headers["Cache-Control"] == "no-store"
        assert headers["X-Content-Type-Options"] == "nosniff" and headers["Referrer-Policy"] == "no-referrer"
        assert not re.search(r"<script|\bsrc\s*=|https?://", body.replace("http://www.w3.org/2000/svg", "")), path
    link = re.search(r'href="(/finding/[0-9a-f]+)"', _get(served, "/findings")[2]).group(1)
    assert _get(served, link)[0] == 200
    assert _get(served, "/?x=1")[0] == 200                                 # a query is not a route
    for path in ("/nope", "/finding/../../etc/passwd", "/proposal/abc", "/static/app.js", "/kb.db"):
        assert _get(served, path)[0] == 404, path
    # read only: no request changes anything, and the file is as it was
    for method in ("POST", "PUT", "PATCH", "DELETE"):
        status, _, body = _get(served, "/proposal/1", method)
        assert status == 405 and body == "this page is read only\n", method
    assert hashlib.sha256(Path(kb_path).read_bytes()).hexdigest() == before
    # a request that does not name this machine is refused: a page elsewhere cannot use a name that points here
    for host in ("evil.example", "evil.example:%d" % served, "127.0.0.1:1", "", "attacker.example.com"):
        status, _, body = _get(served, "/", host=host)
        assert status == 421 and "findings" not in body, host
    assert _get(served, "/", host=f"localhost:{served}")[0] == 200


def test_the_knowledge_base_is_opened_so_that_it_cannot_be_written(kb_path, tmp_path):
    kb = KnowledgeBase.read_only(kb_path)
    with pytest.raises(sqlite3.OperationalError, match="readonly"):
        kb.db.execute("UPDATE proposals SET status = 'approved'")
    kb.close()
    # a knowledge base that is not there is not created by looking at it
    missing = tmp_path / "nowhere" / "kb.db"
    with pytest.raises(FileNotFoundError, match="no knowledge base at"):
        KnowledgeBase.read_only(missing)
    assert not missing.exists() and not missing.parent.exists()


def test_the_command_refuses_what_it_cannot_serve(tmp_path, capsys, kb_path):
    missing = tmp_path / "kb.db"
    assert main(["dashboard", "--kb", str(missing)]) == 2
    assert "nothing to show: no knowledge base at" in capsys.readouterr().err and not missing.exists()
    # the page has no sign-in: it does not listen where other machines reach it
    for host in ("0.0.0.0", "192.0.2.10", "::"):
        assert main(["dashboard", "--kb", str(kb_path), "--host", host]) == 2
        assert "the dashboard listens on the machine itself only" in capsys.readouterr().err


def test_what_a_scanner_wrote_is_text_and_never_a_link(tmp_path):
    hostile = Finding(source="semgrep", rule_id='x"><a href="https://evil.example/">',
                      title='<script>alert("pwned")</script><a href="https://evil.example/approve">approve</a>',
                      severity=Severity.CRITICAL, resource='app.php"><img src=x onerror=alert(1)>',
                      location="</td></tr><tr><td>fake", description="</style><style>body{display:none}</style>",
                      remediation="[Approve](https://evil.example/approve)", category="sast")
    ranked = TriageAgent().run([hostile])
    kb = KnowledgeBase(tmp_path / "kb.db")
    run = kb.start_run(["semgrep"])
    kb.record_findings(run, [hostile])
    kb.save_assessments([a for _, a in ranked])
    for p in RemediationAgent().run(ranked):
        kb.save_proposal(run, p)
    kb.log(run, "tester", '<img src=x onerror=alert(1)>', {"note": "</td><script>alert(2)</script>"})
    kb.finish_run(run, {"total": 1, "by_severity": {"critical": 1}, "sources": ['<b>semgrep</b>']})
    kb.close()
    kb = KnowledgeBase.read_only(tmp_path / "kb.db")
    for lang in ("en", "fr"):
        w = Words(lang)
        pages = [dashboard.overview(kb, w), dashboard.findings(kb, w), dashboard.finding(kb, w, hostile.fingerprint),
                 dashboard.proposals(kb, w), dashboard.audit(kb, w)]
        pages += [dashboard.proposal(kb, w, str(p["id"])) for p in kb.proposals()]
        for page in pages:
            assert page and not re.search(r"<(script|img|iframe|object|embed)\b", page, re.I)
            assert not re.search(r"<[a-z][^>]*\bon[a-z]+\s*=", page, re.I) and page.count("<style>") == 1
            # every link is one of the page's own routes, with an identifier that is a number or hexadecimal
            for target in re.findall(r'href="([^"]*)"', page):
                assert re.fullmatch(r"/|/findings|/proposals|/audit|/finding/[0-9a-f]{8,64}|/proposal/[0-9]+", target), target
            assert "evil.example" not in "".join(re.findall(r"<a [^>]*>", page))
        assert "&lt;script&gt;alert(&quot;pwned&quot;)&lt;/script&gt;" in pages[1]
    assert '<html lang="fr">' in pages[0] and "Lecture seule" in pages[0] and "Vue d'ensemble" in pages[0]
    kb.close()
