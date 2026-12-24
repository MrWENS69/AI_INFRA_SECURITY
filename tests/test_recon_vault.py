"""The posture of a Vault-compatible secret store (#592). The inventories and the API answers replayed here were
recorded from a real server in each state (tests/fixtures/secretstore/README.md)."""
import copy
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from conftest import FIXTURES, closed_port

from aisec import ingest
from aisec.cli import main
from aisec.collectors import base
from aisec.collectors.secretstore import vault as store
from aisec.core.scope import ScopeError
from aisec.ingest import host, vault

FIX = FIXTURES / "secretstore"
API = json.loads((FIX / "api-answers.json").read_text())
AUDIT = "not-tested:vault-audit"


def _recorded(name: str) -> dict:
    return json.loads((FIX / f"store-{name}.json").read_text())


@pytest.mark.parametrize("name, rules", [
    ("dev", {"vault-no-tls", "vault-storage-in-memory", "vault-audit-disabled"}),
    ("new", {"vault-not-initialized", AUDIT}),
    ("sealed", {"vault-sealed", "vault-single-unseal-key", AUDIT}),
    ("no-audit", {"vault-audit-disabled", "vault-single-unseal-key"}),
    ("audit", {"vault-single-unseal-key"}),
    ("forbidden", {"vault-single-unseal-key", AUDIT}),
    # a certificate that was not verified: nothing is asked of that listener, so nothing is known of its state
    ("untrusted", {"vault-tls-certificate-not-verified", "not-tested:vault-state", AUDIT}),
])
def test_each_state_of_a_real_server_gives_its_findings(name, rules):
    """#592. The inventories a real server gave, read back as a file of the inbox."""
    findings = ingest.load_file(FIX / f"store-{name}.json")
    assert {f.rule_id for f in findings} == rules
    assert all(f.source == "recon-vault" and f.resource == "secret store 127.0.0.1" for f in findings)


def test_what_was_not_looked_at_says_why_and_is_never_no_audit_device():
    """#592. A 403 is what a token without rights gets, and what a store with no audit device never answers."""
    reasons = {name: _recorded(name)["audit"] for name in ("new", "sealed", "forbidden", "untrusted")}
    assert reasons["new"] == {"asked": False, "reason": "no token was named (token_env)"}
    assert reasons["sealed"]["reason"].startswith("the store is sealed")
    assert reasons["forbidden"]["status"] == 403 and "read and sudo" in reasons["forbidden"]["reason"]
    assert reasons["untrusted"]["reason"] == "the certificate of the listener was not verified: the token was not sent"
    said = {f.rule_id: f for f in vault.parse(_recorded("forbidden"))}[AUDIT]
    assert said.severity.label == "info" and "not-tested" in said.tags
    assert 'path "sys/audit" { capabilities = ["read", "sudo"] }' in said.description
    assert _recorded("audit")["audit"]["devices"] == [{"path": "file/", "type": "file"}]
    unread = _recorded("untrusted")
    assert unread["seal"] is None and unread["health"] is None and unread["state"]["read"] is False
    state = {f.rule_id: f for f in vault.parse(unread)}["not-tested:vault-state"]
    assert state.severity.label == "info" and "proves nothing" in state.description and "not-tested" in state.tags


def test_the_address_and_the_certificate_set_the_severity():
    """#592. The same store, reached beyond the machine: plain HTTP and "not initialized" weigh more."""
    dev = _recorded("dev")
    rules = {f.rule_id: f.severity.label for f in vault.parse(dev)}
    assert rules["vault-no-tls"] == "low" and rules["vault-storage-in-memory"] == "high"
    private = copy.deepcopy(dev) | {"address": {"ip": "10.0.0.5", "kind": "private"}}
    assert {f.rule_id: f.severity.label for f in vault.parse(private)}["vault-no-tls"] == "high"
    public = copy.deepcopy(_recorded("new")) | {"address": {"ip": "192.0.2.10", "kind": "public"}}
    found = {f.rule_id: f for f in vault.parse(public)}
    assert found["vault-not-initialized"].severity.label == "high" and found["vault-api-on-public-address"].public
    assert {f.rule_id: f.severity.label for f in vault.parse(_recorded("new"))}["vault-not-initialized"] == "medium"
    for days, expected in ((90, None), (30, "medium"), (7, "high"), (-1, "high")):
        inv = copy.deepcopy(_recorded("audit"))
        inv["tls"]["days_left"] = days
        got = {f.rule_id: f.severity.label for f in vault.parse(inv)}.get("vault-tls-certificate-expires-soon")
        assert got == expected, days


class _Replay(BaseHTTPRequestHandler):
    """Answers the three paths with what the real API answered; records the token header of each request."""
    answers: dict = {}
    seen: list = []

    def do_GET(self):  # noqa: N802 (the name http.server calls)
        self.seen.append((self.path, self.headers.get("X-Vault-Token")))
        answer = self.answers.get(self.path, (404, {"errors": []}))
        status, body = answer(self.headers.get("X-Vault-Token")) if callable(answer) else answer
        raw = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args):
        pass


@pytest.fixture
def replay():
    servers = []

    def start(answers):
        handler = type("Handler", (_Replay,), {"answers": answers, "seen": []})
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return f"http://127.0.0.1:{server.server_address[1]}", handler.seen

    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


def _audit(token):
    """What the real server answered: the devices to the token that may read them, 403 to any other."""
    return (200, API["dev-audit-root-file"]) if token == "the-right-one" else (403, API["dev-audit-plain"])


UNSEALED = {"/v1/sys/health": (200, API["dev-health"]), "/v1/sys/seal-status": (200, API["dev-seal-status"]),
            "/v1/sys/audit": _audit}


def test_three_get_requests_and_a_token_only_where_it_is_named(replay):
    """#592."""
    url, seen = replay(UNSEALED)
    inv = store.inspect(url, token_env="STORE_TOKEN", env={"STORE_TOKEN": "the-right-one"})
    assert [path for path, _ in seen] == ["/v1/sys/health", "/v1/sys/seal-status", "/v1/sys/audit"]
    assert [token for _, token in seen] == [None, None, "the-right-one"]      # the two public endpoints get none
    assert inv["audit"] == {"asked": True, "status": 200, "devices": [{"path": "file/", "type": "file"}]}
    assert inv["seal"]["storage_type"] == "inmem" and inv["address"] == {"ip": "127.0.0.1", "kind": "loopback"}
    assert "the-right-one" not in json.dumps(inv)
    seen.clear()
    inv = store.inspect(url, token_env="STORE_TOKEN", env={"STORE_TOKEN": "another"})
    assert inv["audit"]["status"] == 403 and "read and sudo" in inv["audit"]["reason"]
    seen.clear()
    assert store.inspect(url, token_env="STORE_TOKEN", env={})["audit"] == {
        "asked": False, "reason": "the variable STORE_TOKEN is not set"}
    assert store.inspect(url, env={"VAULT_TOKEN": "the-right-one"})["audit"]["asked"] is False    # not named: not used
    assert all(path != "/v1/sys/audit" for path, _ in seen)


def test_a_sealed_store_and_one_never_initialized_are_read_from_their_error_codes(replay):
    """#592. The real codes: 503 sealed, 501 not initialized; the body still tells the state."""
    url, seen = replay({"/v1/sys/health": (503, API["sealed-health"]), "/v1/sys/seal-status": (200, API["sealed-seal-status"]),
                        "/v1/sys/audit": _audit})
    inv = store.inspect(url, token_env="T", env={"T": "the-right-one"})
    assert inv["health"]["status"] == 503 and inv["seal"]["sealed"] is True
    assert inv["audit"]["reason"].startswith("the store is sealed") and all(p != "/v1/sys/audit" for p, _ in seen)
    assert "vault-sealed" in {f.rule_id for f in vault.parse(inv)}
    url, _ = replay({"/v1/sys/health": (501, API["new-health"]), "/v1/sys/seal-status": (200, API["new-seal-status"])})
    assert "vault-not-initialized" in {f.rule_id for f in vault.parse(store.inspect(url))}


def test_what_does_not_answer_as_a_store_is_not_an_empty_inventory(replay, tmp_path, capsys):
    """#592."""
    url, _ = replay({})                                   # a web server: 404 on the three paths
    with pytest.raises(ConnectionError, match="does not answer as a Vault-compatible API"):
        store.inspect(url)
    with closed_port() as port, pytest.raises(ConnectionError, match="did not answer"):
        store.inspect(f"http://127.0.0.1:{port}")
    out = tmp_path / "store.json"
    assert main(["recon", "vault", "--url", url, "--out", str(out)]) == 2
    assert "nothing was read" in capsys.readouterr().err and not out.exists()
    good, _ = replay(UNSEALED)
    assert main(["recon", "vault", "--url", good, "--out", str(out)]) == 0
    assert vault.detect(json.loads(out.read_text())) and "3 finding(s)" in capsys.readouterr().out


def test_a_token_is_named_never_given_and_a_host_that_is_not_a_lab_host_is_refused(replay, tmp_path, capsys, monkeypatch):
    """#592."""
    url, seen = replay(UNSEALED)
    with pytest.raises(ValueError, match="NAME of an environment variable") as refused:
        store.inspect(url, token_env="hvs.CAESIJ-pasted-by-mistake")
    assert "pasted" not in str(refused.value) and seen == []            # the value is not said back, nothing was sent
    assert main(["recon", "vault", "--url", url, "--token-env", "hvs.pasted", "--out", str(tmp_path / "x.json")]) == 2
    assert "hvs.pasted" not in capsys.readouterr().err
    with pytest.raises(ValueError, match="address of the API"):
        store.inspect("127.0.0.1:8200")
    base.check({"kind": "recon-vault", "url": url, "token_env": "STORE_TOKEN", "ca_cert": "/etc/ssl/ca.pem",
                "scope": ["vault.example.com"], "authorized": True})
    monkeypatch.setattr(store, "inspect", lambda *a, **k: pytest.fail("a request was about to be made"))
    ctx = base.Context(out=tmp_path / "out.json", name="store", kb=None)
    with pytest.raises(ScopeError, match="out of scope"):
        base.get("recon-vault").collect({"kind": "recon-vault", "url": "https://vault.example.com:8200"}, ctx)
    with pytest.raises(ValueError, match="one store"):
        base.get("recon-vault").collect({"kind": "recon-vault", "urls": [url, url]}, ctx)
    assert main(["recon", "vault", "--url", "https://vault.example.com:8200", "--out", str(tmp_path / "y.json")]) == 2
    assert "out of scope" in capsys.readouterr().err


def test_the_port_of_a_secret_store_is_a_sensitive_port_of_a_host():
    """#592. Where the API listens is read on the host: on every interface, it is reported like a database."""
    inv = {"format": host.FORMAT, "host": "h", "listening": [{"proto": "tcp", "address": "0.0.0.0", "port": 8200},
                                                             {"proto": "tcp", "address": "127.0.0.1", "port": 8200}]}
    found = [f for f in host.parse(inv) if f.rule_id == "host-sensitive-port-public"]
    assert len(found) == 1 and "Vault / OpenBao API" in found[0].title and found[0].severity.label == "high"
    inv["listening"] = inv["listening"][1:]
    assert not [f for f in host.parse(inv) if f.rule_id == "host-sensitive-port-public"]
