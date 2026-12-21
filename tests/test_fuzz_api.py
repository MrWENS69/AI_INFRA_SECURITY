import json
import time

import pytest
from conftest import ROOT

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
