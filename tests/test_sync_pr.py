"""scripts/open_sync_pr.py against a local server that answers as the REST API of GitHub does (#487, #488).

The script is what a workflow runs, with the token of the repository's sync GitHub App, to open the pull request of
a synchronisation. Here it runs as a workflow runs it, as a command, and the server records what it was asked.
"""
import base64
import hashlib
import json
import re
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

import pytest
from conftest import ROOT, SYSTEM_ENV

TOKEN = "token-of-the-test"        # not a credential: the fake server accepts anything
BASE = "b" * 40
REPO = "/repos/wens/example"


def blob(content: bytes) -> str:
    # git's own identifier of a file's content, as the API gives it: SHA-1 by git's definition, not a signature
    return hashlib.sha1(b"blob %d\0" % len(content) + content, usedforsecurity=False).hexdigest()  # nosemgrep: python.lang.security.insecure-hash-algorithms.insecure-hash-algorithm-sha1


class FakeGitHub:
    """The state of one repository, and every request it received."""

    def __init__(self, files: dict[str, bytes], refuse: tuple[str, int, str] | None = None):
        self.files = {path: blob(content) for path, content in files.items()}      # at the tip of main
        self.refs: dict[str, str] = {"heads/main": BASE}
        self.pulls: list[dict] = []
        self.requests: list[tuple[str, str, dict | None, str]] = []
        self.refuse = refuse
        self.counter = 0

    def answer(self, method: str, target: str, body: dict | None) -> tuple[int, object]:
        url = urlsplit(target)
        path, query = unquote(url.path), parse_qs(url.query)
        if self.refuse and method == self.refuse[0] and path.startswith(REPO + "/git/blobs"):
            return self.refuse[1], {"message": self.refuse[2]}
        if not path.startswith(REPO):
            return 404, {"message": "Not Found"}
        path = path[len(REPO):]
        if method == "GET" and path.startswith("/git/ref/"):
            sha = self.refs.get(path[len("/git/ref/"):])
            return (200, {"object": {"sha": sha}}) if sha else (404, {"message": "Not Found"})
        if method == "GET" and path.startswith("/contents/"):
            sha = self.files.get(path[len("/contents/"):])
            return (200, {"sha": sha}) if sha and query.get("ref") == [BASE] else (404, {"message": "Not Found"})
        if method == "GET" and path == f"/git/commits/{BASE}":
            return 200, {"tree": {"sha": "tree-of-main"}}
        if method == "POST" and path == "/git/blobs":
            return 201, {"sha": blob(base64.b64decode(body["content"]))}
        if method == "POST" and path in ("/git/trees", "/git/commits"):
            self.counter += 1
            return 201, {"sha": f"{path.rsplit('/', 1)[1]}-{self.counter}"}
        if method == "POST" and path == "/git/refs":
            self.refs[body["ref"][len("refs/"):]] = body["sha"]
            return 201, {}
        if method == "PATCH" and path.startswith("/git/refs/"):
            self.refs[path[len("/git/refs/"):]] = body["sha"]
            return 200, {}
        if method == "GET" and path == "/pulls":
            head = query["head"][0].split(":", 1)[1]
            return 200, [p for p in self.pulls if p["head"] == head and p["base"] == query["base"][0]]
        if method == "POST" and path == "/pulls":
            pull = {"number": 7 + len(self.pulls), "html_url": f"https://example.com/pull/{7 + len(self.pulls)}", **body}
            self.pulls.append(pull)
            return 201, pull
        if method == "PATCH" and path.startswith("/pulls/"):
            pull = next(p for p in self.pulls if p["number"] == int(path.rsplit("/", 1)[1]))
            pull.update(body)
            return 200, pull
        return 404, {"message": f"the fake server has no {method} {path}"}


@pytest.fixture
def github():
    servers = []

    def start(files: dict[str, bytes], refuse=None) -> tuple[FakeGitHub, str]:
        state = FakeGitHub(files, refuse)

        class Handler(BaseHTTPRequestHandler):
            def _serve(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length)) if length else None
                state.requests.append((self.command, self.path, body, self.headers.get("Authorization", "")))
                status, answer = state.answer(self.command, self.path, body)
                data = json.dumps(answer).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = do_PATCH = _serve

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return state, f"http://127.0.0.1:{server.server_address[1]}"

    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


def run(tmp_path, url: str, *args: str, token: str = TOKEN):
    (tmp_path / "body.md").write_text("Opened by a workflow.\n")
    env = {"PATH": "/usr/bin:/bin", **SYSTEM_ENV, "GITHUB_API_URL": url, "GITHUB_REPOSITORY": "wens/example",
           "GITHUB_OUTPUT": str(tmp_path / "output.txt"), **({"GH_TOKEN": token} if token else {})}
    return subprocess.run([sys.executable, str(ROOT / "scripts" / "open_sync_pr.py"), "--body-file", "body.md", *args],
                          capture_output=True, text=True, timeout=60, cwd=tmp_path, env=env)


def writes(state: FakeGitHub) -> list[tuple[str, str]]:
    return [(method, urlsplit(path).path[len(REPO):]) for method, path, _, _ in state.requests if method != "GET"]


@pytest.mark.posix("the mode of a file, for a script that runs on GitHub's Linux machines")
def test_the_pull_request_of_a_synchronisation_is_one_commit_made_through_the_api(tmp_path, github):
    state, url = github({"Formula/tool.rb": b"old formula\n", "CHANGELOG.md": b"# Changelog\n", "README.md": b"readme\n"})
    (tmp_path / "Formula").mkdir()
    (tmp_path / "Formula" / "tool.rb").write_bytes(b"new formula\n")
    (tmp_path / "CHANGELOG.md").write_bytes(b"# Changelog\n")                    # the same as on main: left out
    got = run(tmp_path, url, "--branch", "sync/packaging-v9.9.9", "--title", "chore(packaging): the files of v9.9.9",
              "Formula/tool.rb", "CHANGELOG.md")
    assert got.returncode == 0, got.stderr
    assert "pull request #7 opened: https://example.com/pull/7" in got.stdout
    assert "changes Formula/tool.rb" in got.stdout and "CHANGELOG.md" not in got.stdout
    assert writes(state) == [("POST", "/git/blobs"), ("POST", "/git/trees"), ("POST", "/git/commits"),
                             ("POST", "/git/refs"), ("POST", "/pulls")]
    by_path = {urlsplit(path).path[len(REPO):]: body for method, path, body, _ in state.requests if method == "POST"}
    assert by_path["/git/trees"] == {"base_tree": "tree-of-main", "tree": [
        {"path": "Formula/tool.rb", "mode": "100644", "type": "blob", "sha": blob(b"new formula\n")}]}
    # one commit on the tip of main, with no author and no committer: GitHub attributes it to the token and signs it
    assert by_path["/git/commits"] == {"message": "chore(packaging): the files of v9.9.9", "tree": "trees-1", "parents": [BASE]}
    assert by_path["/git/refs"] == {"ref": "refs/heads/sync/packaging-v9.9.9", "sha": "commits-2"}
    assert by_path["/pulls"] == {"title": "chore(packaging): the files of v9.9.9", "head": "sync/packaging-v9.9.9",
                                 "base": "main", "body": "Opened by a workflow.\n"}
    # the token goes in the header of each request and nowhere a person reads
    assert {authorization for _, _, _, authorization in state.requests} == {f"Bearer {TOKEN}"}
    assert TOKEN not in got.stdout + got.stderr
    assert (tmp_path / "output.txt").read_text() == "changed=true\nnumber=7\ncommit=commits-2\n"

    # a second run with a newer file: the same branch is moved and the same pull request updated, none is added
    state.requests.clear()
    (tmp_path / "Formula" / "tool.rb").write_bytes(b"newer formula\n")
    again = run(tmp_path, url, "--branch", "sync/packaging-v9.9.9", "--title", "chore(packaging): the files of v9.9.9", "Formula/tool.rb")
    assert again.returncode == 0 and "pull request #7 updated" in again.stdout
    assert writes(state) == [("POST", "/git/blobs"), ("POST", "/git/trees"), ("POST", "/git/commits"),
                             ("PATCH", "/git/refs/heads/sync/packaging-v9.9.9"), ("PATCH", "/pulls/7")]
    moved = next(body for method, path, body, _ in state.requests if method == "PATCH" and "/git/refs/" in path)
    assert moved["force"] is True and len(state.pulls) == 1


def test_files_that_are_those_of_main_already_open_nothing(tmp_path, github):
    state, url = github({"flake.lock": b'{"nodes": {}}\n'})
    (tmp_path / "flake.lock").write_bytes(b'{"nodes": {}}\n')
    got = run(tmp_path, url, "--branch", "sync/flake-lock", "--title", "chore(nix): flake.lock follows nixpkgs", "flake.lock")
    assert got.returncode == 0 and "nothing to synchronise: the files are those of main already" in got.stdout
    assert writes(state) == [] and state.pulls == []
    assert (tmp_path / "output.txt").read_text() == "changed=false\nnumber=\ncommit=\n"


def test_what_a_synchronisation_may_not_touch_is_refused_before_any_request(tmp_path, github):
    state, url = github({})
    (tmp_path / ".github" / "workflows").mkdir(parents=True)
    (tmp_path / ".github" / "workflows" / "release.yml").write_text("on: push\n")
    (tmp_path / "file.txt").write_text("x\n")
    workflow = run(tmp_path, url, "--branch", "sync/x", "--title", "t", ".github/workflows/release.yml")
    assert workflow.returncode == 1 and "a synchronisation does not change a workflow" in workflow.stderr
    outside = run(tmp_path, url, "--branch", "sync/x", "--title", "t", "../file.txt")
    assert outside.returncode == 1 and "not a path inside the repository" in outside.stderr
    # a branch that is not one of a synchronisation, and no token: a usage error
    assert run(tmp_path, url, "--branch", "main", "--title", "t", "file.txt").returncode == 2
    assert run(tmp_path, url, "--branch", "sync/x", "--title", "t", "file.txt", token="").returncode == 2
    assert writes(state) == []


def test_a_refusal_of_the_api_stops_the_job_and_says_why_without_the_token(tmp_path, github):
    state, url = github({}, refuse=("POST", 403, "Resource not accessible by integration"))
    (tmp_path / "file.txt").write_text("x\n")
    got = run(tmp_path, url, "--branch", "sync/x", "--title", "t", "file.txt")
    assert got.returncode == 1
    assert "not synchronised: POST /git/blobs: HTTP 403: Resource not accessible by integration" in got.stderr
    assert TOKEN not in got.stdout + got.stderr and state.pulls == [] and "heads/sync/x" not in state.refs


# ------------------------------------------------------- the files of a release, in the repository (#487)
def _packaging():
    sys.path.insert(0, str(ROOT / "scripts"))
    try:
        import sync_packaging
    finally:
        sys.path.pop(0)
    return sync_packaging


def test_the_changelog_line_of_the_packaging_files_goes_under_unreleased():
    packaging = _packaging()
    line = "- The Homebrew formula and the Arch Linux `PKGBUILD` kept in the repository are those of v9.9.9.\n"
    released = "# Changelog\n\n## Unreleased\n\n## v9.9.9 - 2026-01-01 - A title\n\n### Changed\n\n- Something of that release.\n"
    # right after a release: the section is empty, and gets its heading
    assert packaging.changelog(released, "9.9.9") == (
        "# Changelog\n\n## Unreleased\n\n### Changed\n\n" + line + "\n## v9.9.9 - 2026-01-01 - A title\n\n### Changed\n\n"
        "- Something of that release.\n")
    # with entries already there: first under the existing heading, the released sections untouched
    busy = "# Changelog\n\n## Unreleased\n\n### Added\n\n- A rule.\n\n### Changed\n\n- Another change.\n\n## v9.9.8 - x\n\n### Changed\n\n- Old.\n"
    assert packaging.changelog(busy, "9.9.9") == busy.replace("### Changed\n\n- Another change.", "### Changed\n\n" + line + "- Another change.", 1)
    # the line of an older version, still unreleased, is replaced: there is one such line, of the latest release
    older = busy.replace("- Another change.\n", "- Another change.\n" + line.replace("9.9.9", "9.9.7"))
    assert packaging.changelog(older, "9.9.9").count("kept in the repository are those of") == 1
    assert line in packaging.changelog(older, "9.9.9")
    # a second run changes nothing
    assert packaging.changelog(packaging.changelog(released, "9.9.9"), "9.9.9") == packaging.changelog(released, "9.9.9")
    # the line of this version written by hand, with its ticket after it, is left as it is (#490: the first real
    # run rewrote it without the ticket, and opened a pull request for that alone)
    by_hand = busy.replace("- Another change.\n", "- Another change.\n" + line.replace("v9.9.9.\n", "v9.9.9. (#479)\n"))
    assert packaging.changelog(by_hand, "9.9.9") == by_hand
    # and a version that only starts the same way is another version: its line is replaced
    longer = busy.replace("- Another change.\n", "- Another change.\n" + line.replace("v9.9.9.", "v9.9.90."))
    assert line in packaging.changelog(longer, "9.9.9") and "v9.9.90." not in packaging.changelog(longer, "9.9.9")
    # the real changelog of the repository takes the line too, once, and no released section moves
    real = (ROOT / "CHANGELOG.md").read_text()
    with_line = packaging.changelog(real, "9.9.9")
    assert with_line.count(line) == 1 and with_line.index(line) < with_line.index("\n## v")
    assert with_line[with_line.index("\n## v"):] == real[real.index("\n## v"):]


def test_the_packaging_files_of_the_release_the_repository_already_holds_change_nothing(tmp_path):
    """#490, the real case: started for the release whose formula and PKGBUILD the repository holds already, the
    script leaves the three files as they are, so no pull request is opened."""
    packaging = _packaging()
    formula = (ROOT / "Formula" / "ai-infra-sec.rb").read_text()
    version = re.search(r"/releases/download/v([0-9.]+)/", formula).group(1)
    log = (ROOT / "CHANGELOG.md").read_text()
    unreleased = log[log.index("## Unreleased\n"):log.index("\n## v")]
    if f"kept in the repository are those of v{version}." not in unreleased:
        # once a release has taken that line with it, the case is put back as it was found: the line someone
        # wrote by hand under "Unreleased", with the ticket after it
        log = ("# Changelog\n\n## Unreleased\n\n### Changed\n\n- The Homebrew formula and the Arch Linux `PKGBUILD` kept in "
               f"the repository are those of v{version}. (#479)\n" + log[log.index("\n## v"):])
    assets, root = tmp_path / "assets", tmp_path / "repository"
    assets.mkdir()
    (root / "Formula").mkdir(parents=True)
    (root / "packaging" / "arch").mkdir(parents=True)
    kept = {"Formula/ai-infra-sec.rb": formula, "packaging/arch/PKGBUILD": (ROOT / "packaging" / "arch" / "PKGBUILD").read_text(),
            "CHANGELOG.md": log}
    for path, text in kept.items():
        (root / path).write_text(text)
    (assets / "ai-infra-sec.rb").write_text(kept["Formula/ai-infra-sec.rb"])
    (assets / "PKGBUILD").write_text(kept["packaging/arch/PKGBUILD"])
    assert packaging.main(["--version", version, "--assets", str(assets), "--root", str(root)]) == 0
    assert {path: (root / path).read_text() for path in kept} == kept


def test_the_files_of_a_release_replace_the_copies_of_the_repository_byte_for_byte(tmp_path):
    packaging = _packaging()
    root, assets = tmp_path / "repo", tmp_path / "assets"
    (root / "Formula").mkdir(parents=True)
    (root / "packaging" / "arch").mkdir(parents=True)
    assets.mkdir()
    (root / "Formula" / "ai-infra-sec.rb").write_text("old\n")
    (root / "packaging" / "arch" / "PKGBUILD").write_text("old\n")
    (root / "CHANGELOG.md").write_text("# Changelog\n\n## Unreleased\n\n## v9.9.9 - 2026-01-01 - A title\n")
    formula = 'class AiInfraSec < Formula\n  url "https://example.com/releases/download/v9.9.9/ai_infra_sec-9.9.9.tar.gz"\nend\n'
    (assets / "ai-infra-sec.rb").write_text(formula)
    (assets / "PKGBUILD").write_text("pkgname=ai-infra-sec\npkgver=9.9.9\npkgrel=1\n")
    args = ["--version", "9.9.9", "--assets", str(assets), "--root", str(root)]
    assert packaging.main(args) == 0
    assert (root / "Formula" / "ai-infra-sec.rb").read_bytes() == (assets / "ai-infra-sec.rb").read_bytes()
    assert (root / "packaging" / "arch" / "PKGBUILD").read_bytes() == (assets / "PKGBUILD").read_bytes()
    assert "are those of v9.9.9." in (root / "CHANGELOG.md").read_text()
    # the files of another version, or a release that lacks one, are refused and nothing is copied
    (root / "Formula" / "ai-infra-sec.rb").write_text("kept\n")
    assert packaging.main(["--version", "9.9.8", "--assets", str(assets), "--root", str(root)]) == 1
    (assets / "PKGBUILD").unlink()
    assert packaging.main(args) == 1
    assert (root / "Formula" / "ai-infra-sec.rb").read_text() == "kept\n"
    # the two files the repository holds today are the ones of the version they name
    for name, path in packaging.FILES.items():
        text = (ROOT / path).read_text()
        version = re.search(r"^pkgver=(\S+)$|/releases/download/v([^/]+)/", text, re.M)
        assert packaging.names_version(name, text, next(g for g in version.groups() if g))
