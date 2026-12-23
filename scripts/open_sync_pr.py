"""Open, or update, the pull request of a synchronisation, with one commit made through the API (#487, #488).

    GH_TOKEN=... python3 scripts/open_sync_pr.py --branch sync/flake-lock --title "..." --body-file body.md FILE...

A workflow that brings a file of the repository up to date (the formula of a release, the lock of the flake) runs
this with the token of the repository's sync GitHub App. A pull request opened with the default token of a workflow
does not start the CI; one opened with the App's token does, like any other.

- The files are read from the working tree and compared with the base branch. If none differs, nothing is opened.
- One commit, whose parent is the tip of the base branch, made with the Git Database API and without an author or a
  committer: GitHub then attributes it to the token it was made with, and signs it. No identity is written here.
- The branch is created, or moved when it exists: one pull request per branch, updated and never duplicated.
- A path under ``.github/workflows/`` is refused: the App has no right on workflows, and a workflow that edits
  workflows is not something a synchronisation does.

The token is read from ``GH_TOKEN`` and never printed. ``GITHUB_API_URL`` and ``GITHUB_REPOSITORY`` are the ones
GitHub Actions sets; the tests point the first at a local server.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path, PurePosixPath


class ApiError(Exception):
    def __init__(self, method: str, path: str, status: int, message: str):
        super().__init__(f"{method} {path}: HTTP {status}: {message}")
        self.status = status


class Api:
    """The few calls this script makes to the REST API of GitHub, for one repository."""

    def __init__(self, base: str, repository: str, token: str):
        self.base, self.repository, self.token = base.rstrip("/"), repository, token

    def call(self, method: str, path: str, body: dict | None = None):
        url = f"{self.base}/repos/{self.repository}{path}"
        if not url.startswith(("https://", "http://127.0.0.1:", "http://localhost:")):
            raise ApiError(method, path, 0, "the API address is neither https nor this machine")
        request = urllib.request.Request(url, method=method, data=None if body is None else json.dumps(body).encode(), headers={
            "Authorization": f"Bearer {self.token}", "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28", "Content-Type": "application/json", "User-Agent": "aisec-sync"})
        try:
            # the address is refused above unless it is https, or this machine for the tests: urllib is never
            # given a file:// one. Hence the two markers, each for the one rule that says so.
            with urllib.request.urlopen(request, timeout=30) as response:      # nosec B310  # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
                return json.loads(response.read() or b"null")
        except urllib.error.HTTPError as error:
            try:
                message = str(json.loads(error.read() or b"{}").get("message") or error.reason)
            except ValueError:
                message = str(error.reason)
            raise ApiError(method, path, error.code, message) from None
        except urllib.error.URLError as error:
            raise ApiError(method, path, 0, str(error.reason)) from None

    def get(self, path: str):
        """The answer, or None when the API says there is no such thing."""
        try:
            return self.call("GET", path)
        except ApiError as error:
            if error.status == 404:
                return None
            raise


def blob_sha(content: bytes) -> str:
    """The identifier git gives a file's content: what the API returns as the ``sha`` of a file. git defines it as
    SHA-1; nothing is signed or protected with it here."""
    return hashlib.sha1(b"blob %d\0" % len(content) + content, usedforsecurity=False).hexdigest()  # nosemgrep: python.lang.security.insecure-hash-algorithms.insecure-hash-algorithm-sha1


def repository_path(name: str) -> str:
    """A path of the repository as the API wants it, or ValueError: not absolute, not outside, not a workflow."""
    path = PurePosixPath(name.replace(os.sep, "/"))
    if path.is_absolute() or ".." in path.parts or not path.parts:
        raise ValueError(f"{name}: not a path inside the repository")
    if path.parts[:2] == (".github", "workflows"):
        raise ValueError(f"{name}: a synchronisation does not change a workflow")
    return str(path)


def sync(api: Api, branch: str, base: str, title: str, body: str, files: list[str], root: Path) -> dict:
    """What was done: ``{"changed": [...], "number": ..., "url": ..., "commit": ...}``, ``changed`` empty when the
    files are those of the base branch already."""
    paths = [repository_path(name) for name in files]
    tip = api.call("GET", f"/git/ref/heads/{urllib.parse.quote(base)}")["object"]["sha"]
    changed = []
    for path in paths:
        local = root / path
        content = local.read_bytes()
        there = api.get(f"/contents/{urllib.parse.quote(path)}?ref={urllib.parse.quote(tip)}")
        if not isinstance(there, dict) or there.get("sha") != blob_sha(content):
            changed.append((path, content, "100755" if os.access(local, os.X_OK) else "100644"))
    if not changed:
        return {"changed": []}
    tree = [{"path": path, "mode": mode, "type": "blob",
             "sha": api.call("POST", "/git/blobs", {"content": base64.b64encode(content).decode(), "encoding": "base64"})["sha"]}
            for path, content, mode in changed]
    parent_tree = api.call("GET", f"/git/commits/{tip}")["tree"]["sha"]
    new_tree = api.call("POST", "/git/trees", {"base_tree": parent_tree, "tree": tree})["sha"]
    # no author and no committer: the commit is then the one of the token it is made with, signed by GitHub
    commit = api.call("POST", "/git/commits", {"message": title, "tree": new_tree, "parents": [tip]})["sha"]
    ref = f"heads/{branch}"
    if api.get(f"/git/ref/{urllib.parse.quote(ref)}") is None:
        api.call("POST", "/git/refs", {"ref": f"refs/{ref}", "sha": commit})
    else:
        api.call("PATCH", f"/git/refs/{urllib.parse.quote(ref)}", {"sha": commit, "force": True})
    owner = api.repository.split("/")[0]
    query = urllib.parse.urlencode({"head": f"{owner}:{branch}", "base": base, "state": "open"})
    existing = api.call("GET", f"/pulls?{query}")
    if existing:
        pull = api.call("PATCH", f"/pulls/{existing[0]['number']}", {"title": title, "body": body})
    else:
        pull = api.call("POST", "/pulls", {"title": title, "head": branch, "base": base, "body": body})
    return {"changed": [path for path, _, _ in changed], "number": pull["number"], "url": pull.get("html_url"),
            "commit": commit, "updated": bool(existing)}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Open or update the pull request of a synchronisation.")
    ap.add_argument("--branch", required=True, help="the branch of the pull request, e.g. sync/flake-lock")
    ap.add_argument("--base", default="main")
    ap.add_argument("--title", required=True, help="the title of the pull request and the message of its commit")
    ap.add_argument("--body-file", required=True)
    ap.add_argument("files", nargs="+", help="files of the working tree to bring to the base branch")
    args = ap.parse_args(argv)
    token, repository = os.environ.get("GH_TOKEN", ""), os.environ.get("GITHUB_REPOSITORY", "")
    if not token or "/" not in repository:
        print("GH_TOKEN and GITHUB_REPOSITORY (owner/name) are needed", file=sys.stderr)
        return 2
    if not args.branch.startswith("sync/"):
        print(f"{args.branch}: the branch of a synchronisation starts with sync/", file=sys.stderr)
        return 2
    api = Api(os.environ.get("GITHUB_API_URL", "https://api.github.com"), repository, token)
    try:
        done = sync(api, args.branch, args.base, args.title, Path(args.body_file).read_text(encoding="utf-8"), args.files, Path.cwd())
    except (ApiError, ValueError, OSError) as error:
        print(f"not synchronised: {error}", file=sys.stderr)
        return 1
    output = os.environ.get("GITHUB_OUTPUT")
    if not done["changed"]:
        print(f"nothing to synchronise: the files are those of {args.base} already")
    else:
        print(f"pull request #{done['number']} {'updated' if done['updated'] else 'opened'}: {done['url']}")
        print(f"commit {done['commit']} changes {', '.join(done['changed'])}")
    if output:
        with open(output, "a", encoding="utf-8") as handle:
            handle.write(f"changed={'true' if done['changed'] else 'false'}\nnumber={done.get('number', '')}\n"
                         f"commit={done.get('commit', '')}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
