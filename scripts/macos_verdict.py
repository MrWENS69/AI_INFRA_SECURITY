"""Say how the macOS jobs of a workflow run ended, and fail only when one ran and did not pass (#661).

    GITHUB_TOKEN=... python3 scripts/macos_verdict.py            # in a workflow: the run it is part of
    python3 scripts/macos_verdict.py --repo OWNER/NAME --run 123

A job that asks for one of GitHub's macOS machines and gets none is cancelled by GitHub after about fifteen
minutes ("The job was not acquired by Runner of type hosted even after multiple attempts"). Nothing of the
repository failed, and the run read as failed. Those jobs are now allowed to end without failing their run, and
this script, run by a job that comes after them, is what keeps a real failure red:

- a macOS job that never got a machine (cancelled, no runner, no step run): said, and not a failure;
- a macOS job that ran and passed: said;
- a macOS job that ran and did not pass (failed, timed out, or stopped once started): exit 1.

It reads the jobs of the run from GitHub's API (GITHUB_API_URL, GITHUB_REPOSITORY, GITHUB_RUN_ID and GITHUB_TOKEN
of the workflow) and changes nothing.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.request

NEVER_STARTED = "GitHub gave it no machine: not run"


def is_macos(job: dict) -> bool:
    return any(str(label).lower().startswith("macos") for label in job.get("labels") or [])


def verdict(job: dict) -> tuple[str, bool]:
    """(what to say of this macOS job, whether it is a failure of the run)."""
    conclusion, status = job.get("conclusion"), job.get("status")
    ran = [s for s in job.get("steps") or [] if s.get("conclusion") in ("success", "failure")]
    if status != "completed":
        return f"not finished ({status})", False
    if conclusion == "success":
        return "ran and passed", False
    if conclusion == "skipped":
        return "skipped", False
    if conclusion == "cancelled" and not job.get("runner_name") and not ran:
        return NEVER_STARTED, False
    return f"ran and did not pass ({conclusion})", True


def jobs_of(api: str, repo: str, run: str, token: str) -> list[dict]:
    out: list[dict] = []
    for page in range(1, 11):
        url = f"{api}/repos/{repo}/actions/runs/{run}/jobs?per_page=100&page={page}"
        if not url.startswith(("https://", "http://127.0.0.1:")):
            raise ValueError(f"not an address this script asks: {api}")
        request = urllib.request.Request(  # noqa: S310 - refused above unless https, or this machine for the tests
            url, headers={"Accept": "application/vnd.github+json", **({"Authorization": f"Bearer {token}"} if token else {})})
        # the address is refused above unless it is https, or this machine for the tests: urllib is never given a
        # file:// one. Hence the two markers, each for the one rule that says so.
        with urllib.request.urlopen(request, timeout=30) as answer:  # noqa: S310  # nosec B310  # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
            got = json.load(answer).get("jobs") or []
        out += got
        if len(got) < 100:
            break
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--api", default=os.environ.get("GITHUB_API_URL", "https://api.github.com"))
    ap.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", ""))
    ap.add_argument("--run", default=os.environ.get("GITHUB_RUN_ID", ""))
    args = ap.parse_args(argv)
    if not args.repo or not args.run:
        print("which run? give --repo and --run, or run this in a workflow", file=sys.stderr)
        return 2
    try:
        jobs = jobs_of(args.api.rstrip("/"), args.repo, args.run, os.environ.get("GITHUB_TOKEN", ""))
    except (OSError, ValueError) as exc:      # not read is not "nothing failed"
        print(f"the jobs of run {args.run} could not be read: {exc}", file=sys.stderr)
        return 2
    macos = [job for job in jobs if is_macos(job)]
    if not macos:
        print("no macOS job in this run")
        return 0
    failed = 0
    for job in macos:
        said, bad = verdict(job)
        name = job.get("name", "?")
        print(f"{name}: {said}")
        if bad:
            failed += 1
            print(f"::error title=macOS job failed::{name}: {said}")
        elif said == NEVER_STARTED:
            print(f"::notice title=macOS not run::{name}: {said}. What it checks is not verified for this run.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
