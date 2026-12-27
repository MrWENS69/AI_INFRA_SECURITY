import json
import time

import pytest
from conftest import ROOT, closed_port

from aisec.redteam.api import ApiFuzzer, load_spec
from aisec.redteam.api.fuzzer import Response
from aisec.redteam.lab.vuln_api import VulnApi

SPEC = ROOT / "lab" / "specs" / "vuln_api.openapi.yaml"


def in_process(api: VulnApi):
    """Send requests straight to the lab API object (no sockets)."""
    def send(op, query, path_params, body):
        start = time.perf_counter()
        q = {k: ("" if v is None else str(v).lower() if isinstance(v, bool) else str(v)) for k, v in query.items()}
        status, ctype, text = api.handle(op.method, op.path, q, json.loads(json.dumps(body)) if body else body)
        return Response(status, text, ctype, time.perf_counter() - start)
    return send


def fuzz(hardened: bool):
    base, ops = load_spec(SPEC)
    fuzzer = ApiFuzzer(base, ops, send=in_process(VulnApi(hardened)))
    return fuzzer, fuzzer.run()


def test_spec_loading():
    base, ops = load_spec(SPEC)
    assert base == "http://127.0.0.1:8082"
    users = next(o for o in ops if o.path == "/api/users")
    assert {(p.name, p.location, p.type) for p in users.params} == {("name", "body", "string"), ("age", "body", "integer")}


def test_finds_every_planted_bug():
    fuzzer, findings = fuzz(hardened=False)
    found = {(f.rule_id, f.location.split(" [")[0]) for f in findings}
    expected = {
        ("sqli", "GET /api/items"), ("path-traversal", "GET /api/files"), ("xss-reflected", "GET /api/search"),
        ("ssti", "POST /api/greet"), ("stack-trace", "POST /api/users"), ("ssrf", "GET /api/fetch"),
        ("command-injection", "GET /api/ping"),
    }
    assert expected <= found
    assert all(f.validated and f.cwes for f in findings)


def test_hardened_api_is_clean():
    _, findings = fuzz(hardened=True)
    assert findings == []


def test_baseline_differential_avoids_false_positive():
    # an endpoint that always returns a stack trace is reported once by nobody: signature is in the baseline
    from aisec.redteam.api.fuzzer import Payload
    hits = ApiFuzzer.oracles(Payload("sqli", "'"), Response(500, "Traceback (most recent call last)", "text/plain", 0.01),
                             Response(500, "Traceback (most recent call last)", "text/plain", 0.01))
    assert hits == []


def test_out_of_scope_base_url_refused():
    _, ops = load_spec(SPEC)
    from aisec.core.scope import ScopeError
    with pytest.raises(ScopeError):
        ApiFuzzer("https://api.example.com", ops)


# ---------------------------------------------------------------- requests that got no answer (#340)
def test_a_run_in_which_no_request_got_an_answer_tested_nothing():
    """Measured before the fix against a port where nothing listens: "269 requests, 0 findings", exit 0. And the 269
    were sent: with the time limit of ten seconds, a host that drops them was waited for 45 minutes (#687)."""
    base, ops = load_spec(SPEC)
    fuzzer = ApiFuzzer(base, ops, send=lambda *a: Response(0, "ConnectionError: connection\nrefused", "", 0.0))
    (f,) = fuzzer.run()
    assert fuzzer.attempts == 2 * len(ops) and fuzzer.unanswered == fuzzer.attempts
    assert fuzzer.not_tested() == (f"none of the {fuzzer.attempts} requests got an answer from http://127.0.0.1:8082: "
                                   "ConnectionError: connection refused")
    assert f.rule_id == "not-tested:api-fuzz" and f.severity.label == "info" and f.tags == ["not-tested"] and not f.validated
    assert "says nothing about it" in f.description
    # a specification with nothing to send is the same: nothing was tried
    empty = ApiFuzzer(base, [], send=in_process(VulnApi(False)))
    assert [x.rule_id for x in empty.run()] == ["not-tested:api-fuzz"]
    assert empty.not_tested() == "the specification has no operation to send a request to"


def test_an_api_whose_first_operations_do_not_answer_is_fuzzed_in_full():
    base, ops = load_spec(SPEC)
    api, sent = in_process(VulnApi(False)), {op.key: 0 for op in ops}

    def slow_to_start(op, query, path_params, body):                      # each operation's first request gets nothing
        sent[op.key] += 1
        return Response(0, "ReadTimeout", "", 0.0) if sent[op.key] == 1 else api(op, query, path_params, body)

    fuzzer = ApiFuzzer(base, ops, send=slow_to_start)
    everything = {(f.rule_id, f.resource) for f in fuzz(hardened=False)[1]}
    assert everything and {(f.rule_id, f.resource) for f in fuzzer.run()} == everything
    assert fuzzer.unanswered == len(ops) and fuzzer.not_tested() == ""


def test_requests_without_an_answer_are_counted_and_the_rest_stands():
    api, calls = in_process(VulnApi(False)), {"n": 0}

    def flaky(op, query, path_params, body):        # every fifth request gets no answer
        calls["n"] += 1
        return Response(0, "ReadTimeout", "", 0.0) if calls["n"] % 5 == 0 else api(op, query, path_params, body)

    base, ops = load_spec(SPEC)
    fuzzer = ApiFuzzer(base, ops, send=flaky)
    findings = fuzzer.run()
    assert 0 < fuzzer.unanswered < fuzzer.attempts and fuzzer.not_tested() == "" and fuzzer.first_error == "ReadTimeout"
    assert findings and not any("not-tested" in f.tags for f in findings)
    # and a run where every request was answered says nothing of the kind
    clean, found = fuzz(hardened=True)
    assert clean.unanswered == 0 and clean.not_tested() == "" and found == []


def test_the_command_does_not_pass_when_nothing_answers(tmp_path, capsys):
    from aisec.cli import main

    out = tmp_path / "f.json"
    with closed_port() as port:
        got = main(["fuzz", "api", "--spec", str(SPEC), "--base-url", f"http://127.0.0.1:{port}", "--fail-on-vuln",
                    "--out", str(out)])
    printed = capsys.readouterr()
    assert got == 2, printed          # was 0
    assert ", 0 findings, " in printed.out and "request(s) got no answer" in printed.out
    assert printed.err.startswith("nothing was tested: none of the ") and "requests got an answer from http://127.0.0.1:" in printed.err
    assert [f["rule_id"] for f in json.loads(out.read_text())["findings"]] == ["not-tested:api-fuzz"]


def test_a_configured_api_campaign_that_reaches_nothing_says_so(caplog):
    from aisec.redteam import runner

    with closed_port() as port, caplog.at_level("WARNING"):
        config = {"kind": "api", "name": "down", "spec": str(SPEC), "base_url": f"http://127.0.0.1:{port}"}
        findings = runner.run_api_campaign(config, [], False)
    assert [f.rule_id for f in findings] == ["not-tested:api-fuzz"]
    assert "api campaign down tested nothing: none of the " in caplog.text


def test_the_command_over_real_http_against_the_lab_api(tmp_path, capsys):
    """The control for the test above: with the lab API answering, the exit codes mean what they say."""
    import threading

    from aisec.cli import main
    from aisec.redteam.lab.vuln_api import serve

    codes = {}
    for hardened in (False, True):
        server = serve("127.0.0.1", 0, hardened)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            codes[hardened] = main(["fuzz", "api", "--spec", str(SPEC), "--fail-on-vuln",
                                    "--base-url", f"http://127.0.0.1:{server.server_address[1]}"])
        finally:
            server.shutdown()
        printed = capsys.readouterr()
        assert "got no answer" not in printed.out and printed.err == ""
    assert codes == {False: 1, True: 0}
