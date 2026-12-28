"""What aisec sends is what it was given: an account of ~/.netrc neither replaces a token nor signs an anonymous request."""
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

import pytest
import requests

from aisec.core import forge, net

PACKAGE = Path(net.__file__).parents[1]


@pytest.fixture
def server(tmp_path, monkeypatch):
    """A server that notes who asks, and sends /moved to itself and /away to the same machine under another name."""
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append((self.path, self.headers.get("Authorization")))
            to = {"/moved": "/here", "/away": f"http://localhost:{self.server.server_port}/there"}.get(self.path)
            self.send_response(302 if to else 200)
            if to:
                self.send_header("Location", to)
            self.send_header("Content-Length", "2" if not to else "0")
            self.end_headers()
            if not to:
                self.wfile.write(b"[]")

        def log_message(self, *args):
            pass

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    Thread(target=httpd.serve_forever, daemon=True).start()
    netrc = tmp_path / "netrc"
    netrc.write_text("machine 127.0.0.1 login other password account\ndefault login any password body\n")
    netrc.chmod(0o600)
    monkeypatch.setenv("NETRC", str(netrc))
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    yield f"http://127.0.0.1:{httpd.server_port}", seen
    httpd.shutdown()
    httpd.server_close()


def test_the_account_of_the_file_is_never_sent(server):
    url, seen = server
    requests.get(url + "/x", headers={"Authorization": "Bearer mine"}, timeout=5)
    assert seen.pop()[1].startswith("Basic ")                              # what requests does by itself
    net.get(url + "/x", headers={"Authorization": "Bearer mine"}, timeout=5)
    net.get(url + "/x", timeout=5)
    with net.Session() as session:
        session.get(url + "/x", auth=("me", "myself"), timeout=5)          # an account given on purpose is sent
    assert [who for _, who in seen] == ["Bearer mine", None, requests.auth._basic_auth_str("me", "myself")]


def test_a_redirection_keeps_the_token_for_the_same_host_only(server):
    url, seen = server
    for path in ("/moved", "/away"):
        net.get(url + path, headers={"Authorization": "Bearer mine"}, timeout=5)
    assert seen == [("/moved", "Bearer mine"), ("/here", "Bearer mine"), ("/away", "Bearer mine"), ("/there", None)]


def test_the_collectors_of_a_forge_send_their_token(server):
    url, seen = server
    assert forge.http_fetch("mine", "aisec-test", "X-Next-Page")(url + "/x") == (200, [], None)
    assert seen == [("/x", "Bearer mine")]


def test_the_authority_that_is_given_wins_over_the_one_of_the_environment(monkeypatch):
    def used(session, **kw):
        return session.merge_environment_settings("https://git.example.com", {}, None, kw.get("verify"), None)["verify"]
    given = net.Session()
    given.verify = "own-ca.pem"                                            # what --ca-cert sets
    monkeypatch.delenv("CURL_CA_BUNDLE", raising=False)
    for name in ("REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"):
        monkeypatch.setenv(name, "system.pem")
        plain = requests.Session()
        plain.verify = "own-ca.pem"
        assert used(plain) == "system.pem"                                 # what requests does by itself
        assert used(given) == "own-ca.pem"
        assert used(net.Session()) == "system.pem"                         # nothing given: the environment is still used
        assert used(given, verify=False) is False
        monkeypatch.delenv(name)


def test_every_module_uses_these_sessions():
    call = re.compile(r"(?<![.\w])requests\.(?:Session|get|post|put|patch|delete|head|options|request)\(")
    found = [f"{path.relative_to(PACKAGE)}:{n}" for path in PACKAGE.rglob("*.py") if path != Path(net.__file__)
             for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1) if call.search(line)]
    assert not found, f"use aisec.core.net, which does not read ~/.netrc: {found}"
