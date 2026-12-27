"""The local web page (#420): it shows what the knowledge base holds, answers to this machine only, and shows what a
scanner wrote as text. It changes nothing, unless decisions are turned on: a fix that waits is then approved or
refused from its page, with a key that only who started the page has."""
import hashlib
import http.client
import json
import re
import sqlite3
import threading
from pathlib import Path
from urllib.parse import urlencode

import pytest

from aisec.cli import main
from aisec.core.kb import KnowledgeBase
from aisec.core.models import Finding, Severity
from aisec.core.triage import TriageAgent
from aisec.exports import dashboard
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
    run = kb.last_run()
    assert run["id"] == 2 and run["summary"]["total"] > 0
    home = dashboard.overview(kb)
    for level, count in run["summary"]["by_severity"].items():
        assert f'<div class="tile {level}"><span class="num">{count}</span>' in home
    assert "Read only: nothing is changed from this page." in home
    rows = kb.open_overview()
    listed = dashboard.findings(kb)
    assert f"{len(rows)} open finding(s)" in listed and listed.count('<a href="/finding/') == min(len(rows), 200)
    assert [r["priority"] for r in rows] == sorted(r["priority"] for r in rows)        # the most urgent first
    # what `aisec approvals list` shows: the same proposals, in the same state
    waiting = kb.proposals("pending-approval")
    fixes = dashboard.proposals(kb)
    assert waiting and f"{len(waiting)} waiting for approval" in fixes
    assert all(f'<a href="/proposal/{p["id"]}">{p["id"]}</a>' in fixes for p in waiting)
    one = dashboard.proposal(kb, str(waiting[0]["id"]))
    assert f"aisec approvals approve {waiting[0]['id']} --by NAME" in one and "pending-approval" in one
    first = rows[0]["fingerprint"]
    detail = dashboard.finding(kb, first)
    assert kb.get_finding(first).rule_id in detail and "first in run" in detail
    assert f"{len(kb.events())} event(s), the latest first" in dashboard.audit(kb)
    # a route that is not one, an identifier that is not one
    for path in ("/nope", "/finding/", "/finding/zz", "/finding/../../etc/passwd", "/proposal/abc", "/proposal/999999",
                 "/proposal/1;drop", "//", "/findings/"):
        assert dashboard.render(kb, path) is None, path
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


def test_the_configuration_given_names_the_knowledge_base_and_must_be_there(tmp_path, monkeypatch, capsys):
    opened = []

    def server(kb, *args, **kwargs):
        opened.append(str(kb))
        raise FileNotFoundError(kb)

    monkeypatch.setattr(dashboard, "server", server)
    monkeypatch.chdir(tmp_path)
    (tmp_path / "mine.yaml").write_text("kb_path: other/kb.db\n")
    (tmp_path / "wrong.yaml").write_text("nope: 3\n")
    for given in ([], ["-c", "mine.yaml"], ["-c", "mine.yaml", "--kb", "this.db"]):
        assert main(["dashboard", *given]) == 2
    assert opened == ["data/aisec.db", "other/kb.db", "this.db"]
    capsys.readouterr()
    for file, said in (("absent.yaml", "cannot be read"), ("wrong.yaml", "unknown config keys")):
        assert main(["dashboard", "-c", file, "--kb", "this.db"]) == 2
        assert said in capsys.readouterr().err
    assert len(opened) == 3
    assert main(["modules", "-c", "wrong.yaml", "show", "cloud-logs"]) == 2          # the FILE given before the word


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
    pages = [dashboard.overview(kb), dashboard.findings(kb), dashboard.finding(kb, hostile.fingerprint),
             dashboard.proposals(kb), dashboard.audit(kb)]
    pages += [dashboard.proposal(kb, str(p["id"])) for p in kb.proposals()]
    for page in pages:
        assert page and not re.search(r"<(script|img|iframe|object|embed)\b", page, re.I)
        assert not re.search(r"<[a-z][^>]*\bon[a-z]+\s*=", page, re.I) and page.count("<style>") == 1
        # every link is one of the page's own routes, with an identifier that is a number or hexadecimal
        for target in re.findall(r'href="([^"]*)"', page):
            assert re.fullmatch(r"/|/findings|/proposals|/audit|/modules|/finding/[0-9a-f]{8,64}|/proposal/[0-9]+", target), target
        assert "evil.example" not in "".join(re.findall(r"<a [^>]*>", page))
    assert "&lt;script&gt;alert(&quot;pwned&quot;)&lt;/script&gt;" in pages[1]
    kb.close()


# ---------------------------------------------------------------- step 2: a fix approved or refused from its page
@pytest.fixture()
def deciding(tmp_path):
    """A page with decisions on, over a knowledge base of its own: these tests change it."""
    path = tmp_path / "kb.db"
    args = ["run", "--kb", str(path), "--out", str(tmp_path / "out")]
    for name in ("prowler-ocsf.json", "trivy.json", "semgrep.json"):
        args += ["-i", str(FIXTURES / name)]
    assert main(args) in (0, 1)
    httpd = dashboard.server(path, port=0, decide=True)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield path, httpd.server_address[1], httpd.decision_key
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(5)


def _post(port: int, path: str, fields, headers: dict | None = None) -> tuple[int, dict, str]:
    body = fields if isinstance(fields, bytes) else urlencode(fields, doseq=True).encode()
    sent = {"Host": f"127.0.0.1:{port}", "Content-Type": "application/x-www-form-urlencoded",
            "Content-Length": str(len(body))} | (headers or {})
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        conn.putrequest("POST", path, skip_host=True, skip_accept_encoding=True)
        for name, value in sent.items():
            conn.putheader(name, value)
        conn.endheaders()
        conn.send(body)
        answer = conn.getresponse()
        return answer.status, dict(answer.getheaders()), answer.read().decode("utf-8")
    finally:
        conn.close()


def _states(path) -> dict[int, str]:
    kb = KnowledgeBase.read_only(path)
    try:
        return {p["id"]: p["status"] for p in kb.proposals()}
    finally:
        kb.close()


def _decisions(path) -> list[dict]:
    kb = KnowledgeBase.read_only(path)
    try:
        return [json.loads(e["detail"]) | {"action": e["action"], "agent": e["agent"]} for e in kb.events()
                if e["action"].startswith("proposal-")]
    finally:
        kb.close()


def test_a_request_without_the_key_or_from_elsewhere_decides_nothing(deciding):
    path, port, key = deciding
    states = _states(path)
    pid = next(i for i, s in states.items() if s == "pending-approval")
    route, own = f"/proposal/{pid}/decide", f"http://127.0.0.1:{port}"
    good = {"by": "wens", "decision": "approve", "key": key}
    # the form is on the page of a fix that waits; the key is asked for, and is in no page
    status, headers, page = _get(port, f"/proposal/{pid}")
    assert status == 200 and f'<form class="decide" method="post" action="{route}">' in page
    assert '<input name="key" type="password" required autocomplete="off">' in page
    assert "form-action 'self'" in headers["Content-Security-Policy"] and headers["Referrer-Policy"] == "same-origin"
    assert len(key) >= 32
    for shown in ("/", "/findings", "/proposals", "/audit", f"/proposal/{pid}"):
        assert key not in _get(port, shown)[2], shown
    refused = [
        (403, "wrong key", {"by": "wens", "decision": "approve"}, {}),
        (403, "wrong key", good | {"key": "guess"}, {}),
        (403, "wrong key", good | {"key": key[:-1]}, {}),
        (403, "wrong key", good | {"key": [key, key]}, {}),                      # the key given twice is not the key
        (403, "does not come from this page", good, {"Origin": "https://evil.example"}),
        (403, "does not come from this page", good, {"Origin": "null"}),
        (403, "does not come from this page", good, {"Origin": f"http://evil.example:{port}"}),
        (403, "does not come from this page", good, {"Sec-Fetch-Site": "cross-site"}),
        (403, "does not come from this page", good, {"Sec-Fetch-Site": "same-site"}),
        (403, "does not come from this page", good, {"Sec-Fetch-Site": "none"}),
        (421, "answers to the address it listens on", good, {"Host": "evil.example", "Origin": own}),
        (415, "sent by the form of the page", json.dumps(good).encode(), {"Content-Type": "application/json"}),
        (415, "sent by the form of the page", good, {"Content-Type": "text/plain"}),
        (413, "larger than a decision", good | {"by": "w" * 5000}, {}),
        (400, "not a decision", b"\xff\xfe=" + key.encode(), {}),
        (400, "not a decision", "&".join(f"f{i}=1" for i in range(20)).encode(), {}),
        (400, "with the name of who decides", good | {"by": ""}, {}),
        (400, "with the name of who decides", good | {"by": " \x1b \n "}, {}),
        (400, "to approve or to refuse", good | {"decision": "apply"}, {}),
        (400, "to approve or to refuse", good | {"decision": ["approve", "reject"]}, {}),
    ]
    for code, why, fields, extra in refused:
        status, _, body = _post(port, route, fields, extra)
        assert (status, why in body) == (code, True), (code, why, status, body)
        assert "nothing was changed" in body or code == 421
    # the key in the address is not the key: it would stay in the history of the browser and in logs
    assert _post(port, f"{route}?key={key}", {"by": "wens", "decision": "approve"})[0] == 403
    assert _post(port, "/proposal/999999/decide", good)[0] == 404
    assert _post(port, "/proposal/1/decide/", good)[0] == 404 and _post(port, "/findings", good)[0] == 404
    assert _get(port, route)[0] == 404 and _get(port, route, "PUT")[0] == 405 and _get(port, route, "DELETE")[0] == 405
    assert _states(path) == states and _decisions(path) == []


def test_a_fix_that_waits_is_decided_from_its_page_and_nothing_is_applied(deciding):
    path, port, key = deciding
    waiting = [i for i, s in _states(path).items() if s == "pending-approval"]
    assert len(waiting) >= 2
    first, second = waiting[:2]
    # what a browser sends with the form of the page
    browser = {"Origin": f"http://127.0.0.1:{port}", "Sec-Fetch-Site": "same-origin"}
    status, headers, body = _post(port, f"/proposal/{first}/decide", {"by": "wens", "decision": "approve", "key": key}, browser)
    assert (status, headers["Location"], body) == (303, f"/proposal/{first}", "")        # a reload does not decide again
    status, _, page = _get(port, f"/proposal/{first}")
    assert "<dt>State:</dt><dd>approved" in page and "<dt>Decided by:</dt><dd>wens</dd>" in page
    assert "<form" not in page                                                       # it does not wait any more
    # the same event as the command line writes, with where the decision was taken
    assert _decisions(path) == [{"proposal_id": first, "by": "wens", "via": "dashboard", "action": "proposal-approved",
                                 "agent": "human"}]
    # a client that is not a browser sends neither header: the key decides
    by = "  wens \x1b[31m\n on call " + "x" * 200
    assert _post(port, f"/proposal/{second}/decide", {"by": by, "decision": "reject", "key": key})[0] == 303
    states = _states(path)
    assert states[first] == "approved" and states[second] == "rejected"
    who = _decisions(path)[1]["by"]
    assert who.startswith("wens [31m on call x") and len(who) == 80 and who.isprintable()
    # a decision already taken is not taken again from the page: a change of mind is for the command line
    status, _, body = _post(port, f"/proposal/{first}/decide", {"by": "wens", "decision": "reject", "key": key}, browser)
    assert status == 409 and f"proposal {first} is approved" in body and "Nothing was changed" in body
    assert _states(path) == states and len(_decisions(path)) == 2
    # nothing was applied: approving is not applying
    kb = KnowledgeBase.read_only(path)
    assert not [e for e in kb.events() if "applied" in e["action"] or "executed" in e["action"]]
    kb.close()


def test_without_the_option_the_page_decides_nothing(kb_path, served):
    before = hashlib.sha256(Path(kb_path).read_bytes()).hexdigest()
    status, headers, page = _get(served, "/proposal/1")
    assert status == 200 and "<form" not in page and "Read only: nothing is changed from this page." in page
    assert "aisec approvals approve 1 --by NAME" in page
    assert "form-action 'none'" in headers["Content-Security-Policy"] and headers["Referrer-Policy"] == "no-referrer"
    for fields in ({"by": "wens", "decision": "approve", "key": ""}, {"by": "wens", "decision": "approve"}):
        status, _, body = _post(served, "/proposal/1/decide", fields)
        assert (status, body) == (405, "this page is read only\n")
    assert hashlib.sha256(Path(kb_path).read_bytes()).hexdigest() == before
    # the pages are the same functions: the form is there only when decisions are on, and only on a fix that waits
    kb = KnowledgeBase.read_only(kb_path)
    waiting = kb.proposals("pending-approval")[0]["id"]
    decided = next(p["id"] for p in kb.proposals() if p["status"] != "pending-approval")
    assert "<form" in dashboard.proposal(kb, str(waiting), dashboard.DECIDE) and "<form" not in dashboard.proposal(kb, str(waiting))
    assert "<form" not in dashboard.proposal(kb, str(decided), dashboard.DECIDE)
    for path in ("/", "/findings", "/proposals", "/audit"):
        assert "<form" not in dashboard.render(kb, path, dashboard.DECIDE)
        assert "with the key shown in the terminal" in dashboard.render(kb, path, dashboard.DECIDE)
    kb.close()


def test_the_command_shows_the_key_in_the_terminal_only_when_asked(kb_path, capsys, monkeypatch):
    started = []
    monkeypatch.setattr(dashboard.ThreadingHTTPServer, "serve_forever", lambda self: started.append(self.decision_key))
    assert main(["dashboard", "--kb", str(kb_path), "--port", "0"]) == 0
    out = capsys.readouterr().out
    assert "(read only, this machine only; Ctrl+C to stop)" in out and "key" not in out and started == [""]
    assert main(["dashboard", "--kb", str(kb_path), "--port", "0", "--decide"]) == 0
    out = capsys.readouterr().out
    assert "(this machine only; Ctrl+C to stop)" in out and "read only" not in out
    assert f"asks for this key: {started[1]}" in out and len(started[1]) >= 32 and started[1] != ""
    # a key per start: the one of an earlier page opens nothing
    assert main(["dashboard", "--kb", str(kb_path), "--port", "0", "--decide"]) == 0
    assert started[2] != started[1]


# ---------------------------------------------------------------- step 3: a fix tried, then applied, from its page
@pytest.fixture()
def applying(tmp_path):
    """A page with applying on. The function it is given stands for the one of the command line: it writes the
    events the executors write, so that the page reads something that happened."""
    path = tmp_path / "kb.db"
    args = ["run", "--kb", str(path), "--out", str(tmp_path / "out")]
    for name in ("prowler-ocsf.json", "trivy.json", "semgrep.json"):
        args += ["-i", str(FIXTURES / name)]
    assert main(args) in (0, 1)
    calls, behaviour = [], {"error": None, "hold": None, "entered": threading.Event()}

    def apply(number: int, execute: bool, who: str) -> None:
        calls.append((number, execute, who))
        behaviour["entered"].set()
        if behaviour["hold"] is not None:
            behaviour["hold"].wait(10)
        if behaviour["error"] is not None:
            raise behaviour["error"]
        kb = KnowledgeBase(path)
        try:
            kb.log(None, "executor", "custodian-dryrun", {"proposal_id": number, "matched": 1})
            if execute:
                kb.log(None, "executor", "custodian-executed", {"proposal_id": number, "by": who})
                kb.set_proposal_status(number, "applied-verified")
                kb.log(None, "executor", "applied-verified", {"proposal_id": number, "remaining": 0})
        finally:
            kb.close()

    httpd = dashboard.server(path, port=0, apply=apply)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield path, httpd.server_address[1], httpd.decision_key, calls, behaviour
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(5)


def test_a_fix_is_tried_then_applied_from_its_page_only_once_approved_and_asked_for(applying):
    path, port, key, calls, _ = applying
    pid = next(i for i, s in _states(path).items() if s == "pending-approval")
    who = {"by": "wens", "key": key}
    page = _get(port, f"/proposal/{pid}")[2]
    assert "Applying changes the real system." in page                    # the line under the title says what is on
    # a fix that waits: it can be decided and tried, not applied
    assert f'<button formaction="/proposal/{pid}/dry-run">Dry run</button>' in page and 'name="confirm"' not in page
    assert '<input type="radio" name="decision" value="approve">' in page and "<button>Send the decision</button>" in page
    assert _post(port, f"/proposal/{pid}/dry-run", who)[0:2][0] == 303 and calls == [(pid, False, "wens")]
    page = _get(port, f"/proposal/{pid}")[2]
    assert "<h2>What was done</h2>" in page and "<td>custodian-dryrun</td><td>matched: 1</td>" in page
    status, _, body = _post(port, f"/proposal/{pid}/apply", who | {"confirm": str(pid)})
    assert status == 409 and f"proposal {pid} is pending-approval: only a fix that was approved is applied" in body
    # a decision without a choice is not one: the Enter key in a field of the form sends this
    assert _post(port, f"/proposal/{pid}/decide", who)[0] == 400 and _states(path)[pid] == "pending-approval"
    assert _post(port, f"/proposal/{pid}/decide", who | {"decision": "approve"})[0] == 303
    # approved: the page asks for its number before it applies
    page = _get(port, f"/proposal/{pid}")[2]
    assert f'<button formaction="/proposal/{pid}/apply">Apply</button>' in page and 'name="confirm"' in page
    assert 'name="decision"' not in page
    for confirm in ({}, {"confirm": ""}, {"confirm": str(pid + 1)}, {"confirm": "yes"}, {"confirm": [str(pid), str(pid)]}):
        status, _, body = _post(port, f"/proposal/{pid}/apply", who | confirm)
        assert status == 400 and f"to apply fix {pid}, type its number in the form: nothing was run" in body
    assert calls == [(pid, False, "wens")] and _states(path)[pid] == "approved"
    status, headers, _ = _post(port, f"/proposal/{pid}/apply", who | {"confirm": str(pid)})
    assert (status, headers["Location"]) == (303, f"/proposal/{pid}") and calls[-1] == (pid, True, "wens")
    assert _states(path)[pid] == "applied-verified"
    page = _get(port, f"/proposal/{pid}")[2]
    assert "<td>custodian-executed</td><td>by: wens</td>" in page and "<td>applied-verified</td><td>remaining: 0</td>" in page
    assert "<td>proposal-approved</td><td>by: wens; via: dashboard</td>" in page
    assert "<form" not in page and "To decide:" not in page              # applied: nothing left to decide or to run
    # and it is not run twice
    for action in ("apply", "dry-run"):
        status, _, body = _post(port, f"/proposal/{pid}/{action}", who | {"confirm": str(pid)})
        assert status == 409 and f"proposal {pid} is applied-verified" in body
    assert len(calls) == 2


def test_a_request_to_apply_without_the_key_or_from_elsewhere_runs_nothing(applying):
    path, port, key, calls, _ = applying
    pid = next(i for i, s in _states(path).items() if s == "pending-approval")
    assert _post(port, f"/proposal/{pid}/decide", {"by": "wens", "key": key, "decision": "approve"})[0] == 303
    states, own = _states(path), f"http://127.0.0.1:{port}"
    good = {"by": "wens", "key": key, "confirm": str(pid)}
    for action in ("apply", "dry-run"):
        route = f"/proposal/{pid}/{action}"
        for code, fields, extra in (
            (403, {"by": "wens", "confirm": str(pid)}, {}),
            (403, good | {"key": "guess"}, {}),
            (403, good, {"Origin": "https://evil.example"}),
            (403, good, {"Origin": "null"}),
            (403, good, {"Sec-Fetch-Site": "cross-site"}),
            (421, good, {"Host": "evil.example", "Origin": own}),
            (415, json.dumps(good).encode(), {"Content-Type": "application/json"}),
            (413, good | {"by": "w" * 5000}, {}),
            (400, good | {"by": ""}, {}),
        ):
            status, _, body = _post(port, route, fields, extra)
            assert status == code, (action, code, status, body)
        assert _post(port, f"{route}?key={key}", {"by": "wens", "confirm": str(pid)})[0] == 403
        assert _post(port, f"/proposal/999999/{action}", good)[0] == 404 and _get(port, route)[0] == 404
    assert calls == [] and _states(path) == states


def test_the_page_says_what_the_tool_said_and_runs_one_fix_at_a_time(applying):
    path, port, key, calls, behaviour = applying
    pid = next(i for i, s in _states(path).items() if s == "pending-approval")
    who = {"by": "wens", "key": key, "confirm": str(pid)}
    assert _post(port, f"/proposal/{pid}/decide", who | {"decision": "approve"})[0] == 303
    # the fix is not run, and why is known
    behaviour["error"] = dashboard.Refused("custodian CLI not found (uv tool install c7n ...)")
    status, _, body = _post(port, f"/proposal/{pid}/dry-run", who)
    assert (status, body) == (409, "refused: custodian CLI not found (uv tool install c7n ...). Nothing was run\n")
    # the tool fails: what is known of what was changed depends on what was asked
    behaviour["error"] = dashboard.Failed("custodian failed (2): \x1b[31mno account answers")
    status, _, body = _post(port, f"/proposal/{pid}/dry-run", who)
    assert status == 502 and body == ("the tool failed: custodian failed (2): [31mno account answers. Nothing was "
                                      "changed: it was a dry run.\n")
    status, _, body = _post(port, f"/proposal/{pid}/apply", who)
    assert status == 502 and "It may have failed after changing something: check the target" in body
    assert _states(path)[pid] == "approved" and [c[1] for c in calls] == [False, False, True]
    # one at a time: while a fix is being run, another request to run one is refused
    behaviour["error"], behaviour["hold"] = None, threading.Event()
    behaviour["entered"].clear()
    first = []
    runner = threading.Thread(target=lambda: first.append(_post(port, f"/proposal/{pid}/dry-run", who)[0]))
    runner.start()
    assert behaviour["entered"].wait(10)
    status, _, body = _post(port, f"/proposal/{pid}/apply", who)
    assert status == 409 and "a fix is being tried or applied from this page" in body
    assert _get(port, "/findings")[0] == 200                              # reading goes on meanwhile
    behaviour["hold"].set()
    runner.join(15)
    assert first == [303] and len(calls) == 4
    # and the next one is taken again
    behaviour["hold"] = None
    assert _post(port, f"/proposal/{pid}/apply", who)[0] == 303 and _states(path)[pid] == "applied-verified"


def test_without_the_option_a_fix_is_not_applied_from_the_page(deciding, capsys, monkeypatch, kb_path):
    path, port, key = deciding
    pid = next(i for i, s in _states(path).items() if s == "pending-approval")
    page = _get(port, f"/proposal/{pid}")[2]
    assert "Dry run" not in page and "formaction" not in page and "Nothing is applied from this page." in page
    for action in ("apply", "dry-run"):
        assert _post(port, f"/proposal/{pid}/{action}", {"by": "wens", "key": key, "confirm": str(pid)})[0] == 404
    assert _states(path)[pid] == "pending-approval"
    # the command: applying turns decisions on, shows the key, and says that it changes the real system
    started = []
    monkeypatch.setattr(dashboard.ThreadingHTTPServer, "serve_forever", lambda self: started.append(self.decision_key))
    assert main(["dashboard", "--kb", str(kb_path), "--port", "0", "--apply"]) == 0
    out = capsys.readouterr().out
    assert f"asks for this key: {started[0]}" in out and len(started[0]) >= 32 and "read only" not in out
    assert "applying is on: a fix that was approved can be applied from its page" in out and "the real system" in out


# ---------------------------------------------------------------- a fix that was applied, rolled back from its page (#436)
@pytest.fixture()
def undoing(tmp_path):
    """A page with applying on, over a knowledge base that holds a quarantine that was applied (the one kind of fix
    that declares its rollback), a scanner's fix that was applied, and fixes that wait. The function the page is
    given stands for the one of the command line: it writes the events the executor writes."""
    import dataclasses

    from aisec import ingest
    from aisec.ingest.falco import link_kubernetes

    path = tmp_path / "kb.db"
    args = ["run", "--kb", str(path), "--out", str(tmp_path / "out")]
    for name in ("prowler-ocsf.json", "trivy.json", "semgrep.json"):
        args += ["-i", str(FIXTURES / name)]
    assert main(args) in (0, 1)
    kb = KnowledgeBase(path)
    alerts = [dataclasses.replace(a, resource="k8s pod ci/builder", raw=dict(a.raw))
              for a in ingest.load_file(FIXTURES / "falco" / "k8s-events.jsonl")]
    link_kubernetes(alerts, [json.loads((FIXTURES / "k8s-inventory.json").read_text())])
    run = kb.start_run({"falco"})
    kb.record_findings(run, alerts)
    quarantine = kb.save_proposal(run, RemediationAgent().propose(alerts[0]))
    other = next(p["id"] for p in kb.proposals() if p["policy_kind"] != "kubernetes")
    for number in (quarantine, other):
        kb.set_proposal_status(number, "applied-verified")
    kb.close()
    calls, behaviour = [], {"error": None}

    def rollback(number: int, execute: bool, who: str) -> None:
        calls.append((number, execute, who))
        if behaviour["error"] is not None:
            raise behaviour["error"]
        kb = KnowledgeBase(path)
        try:
            found = ["pod labels restored; quarantine NetworkPolicy deleted"]
            kb.log(None, "executor-k8s", "kubernetes-rollback-dryrun", {"proposal_id": number, "result": found})
            if execute:
                kb.set_proposal_status(number, "rolled-back")
                kb.log(None, "executor-k8s", "kubernetes-rolled-back", {"proposal_id": number, "by": who, "result": found})
        finally:
            kb.close()

    def apply(number: int, execute: bool, who: str) -> None:
        raise AssertionError("nothing is applied in these tests")

    servers = []

    def start(**given):
        httpd = dashboard.server(path, port=0, **given)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        servers.append(httpd)
        return httpd.server_address[1], httpd.decision_key

    try:
        yield path, start, apply, rollback, calls, behaviour, quarantine, other
    finally:
        for httpd in servers:
            httpd.shutdown()
            httpd.server_close()


def test_a_quarantine_that_was_applied_is_rolled_back_from_its_page(undoing):
    path, start, apply, rollback, calls, _, quarantine, other = undoing
    port, key = start(apply=apply, rollback=rollback)
    who = {"by": "wens", "key": key}
    page = _get(port, f"/proposal/{quarantine}")[2]
    assert f'<form class="decide" method="post" action="/proposal/{quarantine}/rollback-dry-run">' in page
    assert "<button>Dry run of the rollback</button>" in page
    assert f'<button formaction="/proposal/{quarantine}/rollback">Roll back</button>' in page and 'name="confirm"' in page
    assert "Rolling back changes the real cluster" in page and key not in page
    # its dry run changes nothing, and what it found is read on the page
    status, headers, _ = _post(port, f"/proposal/{quarantine}/rollback-dry-run", who)
    assert (status, headers["Location"]) == (303, f"/proposal/{quarantine}") and calls == [(quarantine, False, "wens")]
    assert _states(path)[quarantine] == "applied-verified"
    page = _get(port, f"/proposal/{quarantine}")[2]
    assert "<td>kubernetes-rollback-dryrun</td><td>result: [&#x27;pod labels restored; quarantine NetworkPolicy deleted&#x27;]</td>" in page
    # the rollback asks for the number of the fix, typed again
    for confirm in ({}, {"confirm": ""}, {"confirm": str(quarantine + 1)}, {"confirm": "yes"}):
        status, _, body = _post(port, f"/proposal/{quarantine}/rollback", who | confirm)
        assert status == 400 and f"to roll back fix {quarantine}, type its number in the form: nothing was run" in body
    assert len(calls) == 1 and _states(path)[quarantine] == "applied-verified"
    status, headers, _ = _post(port, f"/proposal/{quarantine}/rollback", who | {"confirm": str(quarantine)})
    assert (status, headers["Location"]) == (303, f"/proposal/{quarantine}") and calls[-1] == (quarantine, True, "wens")
    assert _states(path)[quarantine] == "rolled-back"
    page = _get(port, f"/proposal/{quarantine}")[2]
    assert "<td>kubernetes-rolled-back</td><td>by: wens; result:" in page
    assert "Roll back</button>" not in page and "/rollback-dry-run" not in page     # rolled back: the form is gone
    # and it is not rolled back twice
    for action in ("rollback", "rollback-dry-run"):
        status, _, body = _post(port, f"/proposal/{quarantine}/{action}", who | {"confirm": str(quarantine)})
        assert status == 409 and f"proposal {quarantine} is rolled-back: only a fix that was applied is rolled back" in body
    assert len(calls) == 2


def test_a_fix_that_has_no_rollback_is_told_so_and_shows_no_button(undoing):
    path, start, apply, rollback, calls, _, quarantine, other = undoing
    port, key = start(apply=apply, rollback=rollback)
    who = {"by": "wens", "key": key}
    page = _get(port, f"/proposal/{other}")[2]
    assert "This fix was applied. There is no rollback for this kind of fix." in page
    assert "<form" not in page and "Roll back" not in page
    # a fix that waits has no rollback form either, and asking for one runs nothing
    waiting = next(i for i, s in _states(path).items() if s == "pending-approval")
    assert "Roll back" not in _get(port, f"/proposal/{waiting}")[2]
    status, _, body = _post(port, f"/proposal/{waiting}/rollback", who | {"confirm": str(waiting)})
    assert status == 409 and f"proposal {waiting} is pending-approval: only a fix that was applied is rolled back" in body
    assert _post(port, "/proposal/999999/rollback-dry-run", who)[0] == 404 and calls == []


def test_a_rollback_is_asked_with_the_key_from_the_page_and_says_what_went_wrong(undoing):
    path, start, apply, rollback, calls, behaviour, quarantine, _ = undoing
    port, key = start(apply=apply, rollback=rollback)
    who = {"by": "wens", "key": key, "confirm": str(quarantine)}
    assert _post(port, f"/proposal/{quarantine}/rollback", who | {"key": "wrong"})[0] == 403
    assert _post(port, f"/proposal/{quarantine}/rollback", who | {"by": ""})[0] == 400
    status, _, body = _post(port, f"/proposal/{quarantine}/rollback", who, {"Origin": "http://elsewhere.example.com"})
    assert status == 403 and "does not come from this page" in body
    assert calls == [] and _states(path)[quarantine] == "applied-verified"
    # the executor refuses (another cluster): the page says so, nothing was run
    behaviour["error"] = dashboard.Refused("the plan was computed for cluster 'a', this kubeconfig points to 'b'")
    status, _, body = _post(port, f"/proposal/{quarantine}/rollback", who)
    assert status == 409 and body.startswith("refused: the plan was computed for cluster") and "Nothing was run" in body
    # the cluster fails: what is known of what was changed is said, for the dry run and for the rollback
    behaviour["error"] = dashboard.Failed("HTTPSConnectionPool: connection refused")
    status, _, body = _post(port, f"/proposal/{quarantine}/rollback-dry-run", who)
    assert status == 502 and "connection refused" in body and "Nothing was changed: it was a dry run." in body
    status, _, body = _post(port, f"/proposal/{quarantine}/rollback", who)
    assert status == 502 and "It may have failed after changing something" in body
    assert _states(path)[quarantine] == "applied-verified"


def test_without_the_function_the_page_names_the_command_and_has_no_rollback(undoing):
    """Read only, deciding, or applying without a rollback given: the page says how the fix is undone from the
    command line, shows no button, and the address of a rollback is no page."""
    path, start, apply, rollback, calls, _, quarantine, _ = undoing
    for given in ({}, {"decide": True}, {"apply": apply}):
        port, key = start(**given)
        page = _get(port, f"/proposal/{quarantine}")[2]
        assert f"To undo it: <code>aisec approvals rollback {quarantine}</code>" in page and "Roll back" not in page
        status = _post(port, f"/proposal/{quarantine}/rollback", {"by": "wens", "key": key, "confirm": str(quarantine)})[0]
        assert status == (405 if not given else 404)
    assert calls == [] and _states(path)[quarantine] == "applied-verified"
