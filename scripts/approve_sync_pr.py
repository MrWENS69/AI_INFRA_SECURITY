"""Approve and merge the pull request a release's synchronisation opened, once it is checked again (#501).

    GH_TOKEN=... python3 scripts/approve_sync_pr.py --number 500 --version 0.5.6 --commit SHA --assets DIR \\
        --require "Tests, policies and rules" [--require ...] [--wait 2400] [--every 30]

Run by the job that follows the one which opened the pull request (``sync-packaging.yml``), with the token of that
job: never the token of the App, which opens the pull request and does nothing else. ``DIR`` holds the two files of
the release, downloaded again by this job.

Nothing is taken from the pull request on trust. Each condition is read from the API when the script runs:

1. the pull request is open, goes into ``main``, comes from a branch of this repository named
   ``sync/packaging-v<version>`` (never a fork), was opened by a bot, and its head is ``--commit``;
2. that commit has one parent, is verified, and its parent is on ``main``;
3. it changes ``Formula/ai-infra-sec.rb``, ``packaging/arch/PKGBUILD`` and ``CHANGELOG.md``, and nothing else;
4. the formula and the PKGBUILD at that commit are, byte for byte, the files of ``DIR``;
5. the changelog at that commit is the one of its parent with the line ``sync_packaging.py`` writes;
6. every check of that commit is finished and none failed, each ``--require`` name among them.

Then it approves that commit and merges that commit. A condition that does not hold: nothing is approved, the reason
is printed, the exit status is 1, and the pull request waits for a person.
"""
from __future__ import annotations

import argparse
import base64
import os
import re
import sys
import time
import urllib.parse
from pathlib import Path

from open_sync_pr import Api, ApiError, blob_sha
from sync_packaging import FILES, changelog

CHANGELOG = "CHANGELOG.md"
PASSED = ("success", "skipped", "neutral")


class Refused(Exception):
    """A condition does not hold: the pull request is left to a person."""


def _quoted(path: str) -> str:
    return urllib.parse.quote(path)


def the_pull_request(api: Api, number: int, version: str, commit: str) -> dict:
    pull = api.get(f"/pulls/{number}")
    if pull is None:
        raise Refused(f"there is no pull request #{number}")
    branch = f"sync/packaging-v{version}"
    for holds, why in (
            (pull.get("state") == "open", "it is not open"),
            ((pull.get("base") or {}).get("ref") == "main", "it does not go into main"),
            (((pull.get("head") or {}).get("repo") or {}).get("full_name") == api.repository,
             "its branch is not a branch of this repository"),
            ((pull.get("head") or {}).get("ref") == branch, f"its branch is not {branch}"),
            ((pull.get("user") or {}).get("type") == "Bot", "it was not opened by a bot"),
            ((pull.get("head") or {}).get("sha") == commit, "its head is not the commit this run created")):
        if not holds:
            raise Refused(f"pull request #{number}: {why}")
    return pull


def the_commit(api: Api, commit: str) -> str:
    """The parent of the commit, once the commit is one verified commit on top of main."""
    found = api.get(f"/commits/{commit}")
    if found is None:
        raise Refused(f"there is no commit {commit}")
    parents = found.get("parents") or []
    if len(parents) != 1:
        raise Refused(f"the commit has {len(parents)} parents, not one")
    if (((found.get("commit") or {}).get("verification") or {}).get("verified")) is not True:
        raise Refused("the commit is not verified")
    parent = parents[0]["sha"]
    compared = api.get(f"/compare/{parent}...main") or {}
    if compared.get("status") not in ("ahead", "identical"):
        raise Refused("the parent of the commit is not on main")
    return parent


def the_files(api: Api, number: int, commit: str, parent: str, version: str, assets: Path) -> None:
    changed = api.call("GET", f"/pulls/{number}/files?per_page=100")
    names = sorted(entry.get("filename") for entry in changed)
    expected = sorted([*FILES.values(), CHANGELOG])
    if names != expected:
        raise Refused(f"it changes {', '.join(map(str, names)) or 'nothing'}, not exactly {', '.join(expected)}")

    def blob_at(path: str, ref: str) -> str:
        entry = api.get(f"/contents/{_quoted(path)}?ref={ref}")
        if not isinstance(entry, dict) or not entry.get("sha"):
            raise Refused(f"{path} is not at {ref}")
        return entry["sha"]

    for name, path in FILES.items():
        if blob_at(path, commit) != blob_sha((assets / name).read_bytes()):
            raise Refused(f"{path} is not the file {name} of the release v{version}")
    before = api.call("GET", f"/git/blobs/{blob_at(CHANGELOG, parent)}")
    text = base64.b64decode(before["content"]).decode("utf-8")
    if blob_at(CHANGELOG, commit) != blob_sha(changelog(text, version).encode("utf-8")):
        raise Refused(f"{CHANGELOG} is not the one of main with the line of v{version}")


def the_checks(api: Api, commit: str, required: list[str], wait: int, every: int) -> int:
    """The number of checks of the commit, once all are finished and none failed."""
    deadline = time.monotonic() + wait
    while True:
        latest: dict[str, dict] = {}
        page = 1
        while True:
            runs = (api.call("GET", f"/commits/{commit}/check-runs?per_page=100&page={page}") or {}).get("check_runs") or []
            for run in runs:
                known = latest.get(run["name"])
                if known is None or str(run.get("started_at") or "") >= str(known.get("started_at") or ""):
                    latest[run["name"]] = run
            if len(runs) < 100:
                break
            page += 1
        failed = sorted(name for name, run in latest.items()
                        if run.get("status") == "completed" and run.get("conclusion") not in PASSED)
        if failed:
            raise Refused("a check did not pass: " + ", ".join(failed))
        pending = sorted(name for name, run in latest.items() if run.get("status") != "completed")
        missing = sorted(name for name in required if name not in latest)
        if not pending and not missing:
            for name in required:
                if latest[name].get("conclusion") != "success":
                    raise Refused(f"the check {name} did not run")
            return len(latest)
        if time.monotonic() >= deadline:
            raise Refused("the checks are not finished: " + ", ".join(pending + [f"{name} (not started)" for name in missing]))
        time.sleep(every)


def approve(api: Api, number: int, version: str, commit: str, assets: Path, required: list[str], wait: int,
            every: int) -> int:
    the_pull_request(api, number, version, commit)
    parent = the_commit(api, commit)
    the_files(api, number, commit, parent, version, assets)
    checks = the_checks(api, commit, required, wait, every)
    the_pull_request(api, number, version, commit)      # still open, and its head has not moved while waiting
    api.call("POST", f"/pulls/{number}/reviews", {
        "commit_id": commit, "event": "APPROVE",
        "body": f"Checked by the workflow that opened it: the formula and the PKGBUILD are the files of the release "
                f"v{version}, byte for byte; the changelog gets its one line; nothing else changes; {checks} checks "
                "of this commit are finished and none failed."})
    api.call("PUT", f"/pulls/{number}/merge", {"merge_method": "merge", "sha": commit})
    return checks


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Approve and merge the packaging pull request of a release, once checked again.")
    ap.add_argument("--number", required=True, type=int)
    ap.add_argument("--version", required=True)
    ap.add_argument("--commit", required=True)
    ap.add_argument("--assets", required=True, help="the folder that holds the two files of the release")
    ap.add_argument("--require", action="append", default=[], help="a check that must have passed (repeatable)")
    ap.add_argument("--wait", type=int, default=2400, help="seconds to wait for the checks")
    ap.add_argument("--every", type=int, default=30)
    args = ap.parse_args(argv)
    token, repository = os.environ.get("GH_TOKEN"), os.environ.get("GITHUB_REPOSITORY")
    if not token or not repository:
        print("GH_TOKEN and GITHUB_REPOSITORY must be set", file=sys.stderr)
        return 2
    if not re.fullmatch(r"\d+\.\d+\.\d+", args.version) or not re.fullmatch(r"[0-9a-f]{40}", args.commit):
        print("not a version, or not a commit", file=sys.stderr)
        return 2
    api = Api(os.environ.get("GITHUB_API_URL", "https://api.github.com"), repository, token)
    try:
        checks = approve(api, args.number, args.version, args.commit, Path(args.assets), args.require, args.wait, args.every)
    except Refused as refused:
        print(f"not approved, the pull request waits for a person: {refused}", file=sys.stderr)
        return 1
    except (ApiError, OSError, KeyError, ValueError) as error:
        print(f"not approved, the pull request waits for a person: {error}", file=sys.stderr)
        return 1
    print(f"pull request #{args.number} approved and merged at {args.commit}: {checks} checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
