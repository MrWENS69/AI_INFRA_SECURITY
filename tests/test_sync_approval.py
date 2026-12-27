"""The pull request a release's synchronisation opened is approved and merged only once it is checked again (#501).

``scripts/approve_sync_pr.py`` against a local server that answers as the REST API of GitHub does: the pull request
as the workflow opens it is approved and merged, pinned to its commit; and for each condition that does not hold,
nothing is written and the reason is said.
"""
import base64
import importlib.util
import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

import pytest
from conftest import ROOT, SYSTEM_ENV

REPO, TOKEN, VERSION, NUMBER = "wens/example", "a-token-of-the-job", "9.9.9", 12
COMMIT, PARENT = "c" * 40, "a" * 40
FORMULA, PKGBUILD = b"class AiInfraSec < Formula\nend\n", b"pkgver=9.9.9\n"
BEFORE = "# Changelog\n\n## Unreleased\n\n## v9.9.9 - 2026-01-01 - A title\n\n### Changed\n\n- Something.\n"
REQUIRED = ("Tests", "Scanners", "brew install", "makepkg")


def _script(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


blob = _script("open_sync_pr").blob_sha
AFTER = _script("sync_packaging").changelog(BEFORE, VERSION)


class Fake:
    """One pull request as the workflow opens it, the checks of its commit, and every request received."""

    def __init__(self):
        self.pull = {"number": NUMBER, "state": "open", "base": {"ref": "main"}, "user": {"type": "Bot"},
                     "head": {"ref": f"sync/packaging-v{VERSION}", "sha": COMMIT, "repo": {"full_name": REPO}}}
        self.commit = {"parents": [{"sha": PARENT}], "commit": {"verification": {"verified": True}}}
        self.compare = "identical"
        self.changed = ["CHANGELOG.md", "Formula/ai-infra-sec.rb", "packaging/arch/PKGBUILD"]
        self.at = {("Formula/ai-infra-sec.rb", COMMIT): FORMULA, ("packaging/arch/PKGBUILD", COMMIT): PKGBUILD,
                   ("CHANGELOG.md", COMMIT): AFTER.encode(), ("CHANGELOG.md", PARENT): BEFORE.encode()}
        self.checks = [{"name": name, "status": "completed", "conclusion": "success", "started_at": "2026-01-01T00:00:00Z"}
                       for name in (*REQUIRED, "CodeQL")]
        self.checks.append({"name": "Another job", "status": "completed", "conclusion": "skipped", "started_at": "x"})
        self.requests: list[tuple[str, str, dict | None, str]] = []

    def answer(self, method: str, target: str, body: dict | None) -> tuple[int, object]:
        url = urlsplit(target)
        path, query = unquote(url.path), parse_qs(url.query)
        prefix = f"/repos/{REPO}"
        if not path.startswith(prefix):
            return 404, {"message": "Not Found"}
        path = path[len(prefix):]
        if method == "GET" and path == f"/pulls/{NUMBER}":
            return 200, self.pull
        if method == "GET" and path == f"/pulls/{NUMBER}/files":
            return 200, [{"filename": name, "status": "modified"} for name in self.changed]
        if method == "GET" and path == f"/commits/{COMMIT}":
            return 200, self.commit
        if method == "GET" and path == f"/commits/{COMMIT}/check-runs":
            return 200, {"check_runs": self.checks if query.get("page") == ["1"] else []}
        if method == "GET" and path == f"/compare/{PARENT}...main":
            return 200, {"status": self.compare}
        if method == "GET" and path.startswith("/contents/"):
            content = self.at.get((path[len("/contents/"):], query.get("ref", [""])[0]))
            return (200, {"sha": blob(content)}) if content is not None else (404, {"message": "Not Found"})
        if method == "GET" and path.startswith("/git/blobs/"):
            for content in self.at.values():
                if blob(content) == path[len("/git/blobs/"):]:
                    return 200, {"encoding": "base64", "content": base64.b64encode(content).decode()}
            return 404, {"message": "Not Found"}
        if (method, path) in (("POST", f"/pulls/{NUMBER}/reviews"), ("PUT", f"/pulls/{NUMBER}/merge")):
            return 200, {"merged": True}
        return 404, {"message": f"the fake server has no {method} {path}"}

    def writes(self) -> list[tuple[str, str, dict | None]]:
        return [(method, target.rsplit("/", 1)[1], body) for method, target, body, _ in self.requests if method != "GET"]


@pytest.fixture
def github(tmp_path):
    state = Fake()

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

        do_GET = do_POST = do_PUT = _serve

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    assets = tmp_path / "release"
    assets.mkdir()
    (assets / "ai-infra-sec.rb").write_bytes(FORMULA)
    (assets / "PKGBUILD").write_bytes(PKGBUILD)

    def run(*extra: str, commit: str = COMMIT, wait: str = "0"):
        env = {"PATH": "/usr/bin:/bin", **SYSTEM_ENV, "GITHUB_API_URL": f"http://127.0.0.1:{server.server_address[1]}",
               "GITHUB_REPOSITORY": REPO, "GH_TOKEN": TOKEN}
        args = [sys.executable, str(ROOT / "scripts" / "approve_sync_pr.py"), "--number", str(NUMBER), "--version", VERSION,
                "--commit", commit, "--assets", str(assets), "--wait", wait, "--every", "1"]
        for name in REQUIRED:
            args += ["--require", name]
        return subprocess.run([*args, *extra], capture_output=True, text=True, timeout=60, cwd=tmp_path, env=env)

    yield state, run
    server.shutdown()
    server.server_close()


def test_the_pull_request_the_workflow_opened_is_approved_and_merged_at_its_commit(github):
    state, run = github
    done = run()
    assert done.returncode == 0, done.stderr
    assert f"pull request #{NUMBER} approved and merged at {COMMIT}: 6 checks passed" in done.stdout
    # two writes, in this order, both pinned to the commit that was checked; every read came before
    (approval, review), (merge, merged) = [(what, body) for _, what, body in state.writes()]
    assert (approval, merge) == ("reviews", "merge")
    assert review["event"] == "APPROVE" and review["commit_id"] == COMMIT and "byte for byte" in review["body"]
    assert merged == {"merge_method": "merge", "sha": COMMIT}
    methods = [method for method, _, _, _ in state.requests]
    assert methods[-2:] == ["POST", "PUT"] and set(methods[:-2]) == {"GET"}
    # the token goes in the header of each request and is printed nowhere
    assert all(authorization == f"Bearer {TOKEN}" for _, _, _, authorization in state.requests)
    assert TOKEN not in done.stdout + done.stderr


def _fork(state):
    state.pull["head"]["repo"]["full_name"] = "someone/example"


def _branch(state):
    state.pull["head"]["ref"] = "sync/packaging-v9.9.8"


def _person(state):
    state.pull["user"]["type"] = "User"


def _closed(state):
    state.pull["state"] = "closed"


def _moved(state):
    state.pull["head"]["sha"] = "d" * 40


def _two_parents(state):
    state.commit["parents"].append({"sha": "b" * 40})


def _unverified(state):
    state.commit["commit"]["verification"]["verified"] = False


def _off_main(state):
    state.compare = "diverged"


def _another_file(state):
    state.changed.append(".github/workflows/release.yml")


def _formula(state):
    state.at[("Formula/ai-infra-sec.rb", COMMIT)] = FORMULA + b"system 'curl', 'https://example.com/x'\n"


def _pkgbuild(state):
    state.at[("packaging/arch/PKGBUILD", COMMIT)] = PKGBUILD + b"# one more line\n"


def _changelog(state):
    state.at[("CHANGELOG.md", COMMIT)] = AFTER.encode() + b"\n- Something slipped in.\n"


def _failed(state):
    state.checks[1]["conclusion"] = "failure"


def _missing(state):
    state.checks = [check for check in state.checks if check["name"] != "makepkg"]


def _running(state):
    state.checks[0].update(status="in_progress", conclusion=None)


def _required_skipped(state):
    state.checks[2]["conclusion"] = "skipped"


@pytest.mark.parametrize("wrong, says", [
    (_fork, "not a branch of this repository"), (_branch, "its branch is not sync/packaging-v9.9.9"),
    (_person, "not opened by a bot"), (_closed, "it is not open"), (_moved, "not the commit this run created"),
    (_two_parents, "2 parents"), (_unverified, "not verified"), (_off_main, "not on main"),
    (_another_file, "not exactly"), (_formula, "is not the file ai-infra-sec.rb of the release"),
    (_pkgbuild, "is not the file PKGBUILD of the release"), (_changelog, "is not the one of main with the line"),
    (_failed, "a check did not pass: Scanners"), (_missing, "makepkg (not started)"),
    (_running, "the checks are not finished: Tests"), (_required_skipped, "the check brew install did not run"),
], ids=lambda value: getattr(value, "__name__", ""))
def test_a_condition_that_does_not_hold_leaves_the_pull_request_to_a_person(github, wrong, says):
    state, run = github
    wrong(state)
    done = run()
    assert done.returncode == 1 and done.stdout == ""
    assert "not approved, the pull request waits for a person" in done.stderr and says in done.stderr
    assert state.writes() == [] and TOKEN not in done.stderr


def test_the_checks_are_waited_for_and_what_is_given_is_a_version_and_a_commit(github):
    state, run = github
    state.checks[0].update(status="in_progress", conclusion=None)

    def finish():
        state.checks[0].update(status="completed", conclusion="success")

    threading.Timer(1.5, finish).start()
    done = run(wait="20")
    assert done.returncode == 0 and [what for _, what, _ in state.writes()] == ["reviews", "merge"]
    # a commit that is not one, before any request
    before = len(state.requests)
    done = run(commit="main")
    assert done.returncode == 2 and "not a commit" in done.stderr and len(state.requests) == before
