"""The script of the workflow that deletes the branch of a closed pull request, run for real (#508).

The step of ``branch-cleanup.yml`` is taken out of the workflow and run by bash as GitHub runs it, with a stand-in
for ``gh`` first on the PATH that answers from a description of the repository and records each call. Started for a
pull request by its number, the script reads that pull request from the API and deletes its branch only when it is
closed, comes from a branch of this repository that is not the default one, and that branch has not moved.
"""
import json
import os
import subprocess
import sys

import pytest
import yaml
from conftest import ROOT

REPO, HEAD = "wens/example", "c" * 40
GH = r'''#!%s
import json, os, sys
state = json.load(open(os.environ["FAKE_STATE"]))
args = sys.argv[1:]
with open(os.environ["FAKE_CALLS"], "a") as calls:
    calls.write(json.dumps(args) + "\n")
assert args[0] == "api", args
method = args[args.index("--method") + 1] if "--method" in args else "GET"
path = next(a for a in args[1:] if a.startswith("repos/"))[len("repos/%s"):]
if method == "DELETE":
    sys.exit(0 if path.startswith("/git/refs/heads/") else 1)
if path.startswith("/pulls/"):
    pull = state["pulls"].get(path[len("/pulls/"):])
    if pull is None:
        sys.stderr.write("gh: Not Found (HTTP 404)\n"); sys.exit(1)
    print(json.dumps(pull)); sys.exit(0)
if path.startswith("/git/ref/heads/"):
    tip = state["branches"].get(path[len("/git/ref/heads/"):])
    if tip is None:
        sys.stderr.write("gh: Not Found (HTTP 404)\n"); sys.exit(1)
    print(tip); sys.exit(0)
if path == "/pulls":
    head = next(a for a in args if a.startswith("head="))[len("head="):].split(":", 1)[1]
    print(sum(1 for p in state["pulls"].values() if p["state"] == "open" and p["head"]["ref"] == head)); sys.exit(0)
sys.exit(1)
''' % (sys.executable, REPO)


def _pull(state="closed", ref="sync/packaging-v9.9.9", repo=REPO, sha=HEAD):
    return {"state": state, "head": {"ref": ref, "sha": sha, "repo": {"full_name": repo} if repo else None},
            "base": {"repo": {"default_branch": "main"}}}


@pytest.fixture
def cleanup(tmp_path):
    workflow = yaml.safe_load((ROOT / ".github" / "workflows" / "branch-cleanup.yml").read_text(encoding="utf-8"))
    (step,) = workflow["jobs"]["delete"]["steps"]
    (tmp_path / "step.sh").write_text(step["run"], encoding="utf-8")
    fake = tmp_path / "bin"
    fake.mkdir()
    (fake / "gh").write_text(GH, encoding="utf-8")
    (fake / "gh").chmod(0o755)

    def run(pulls: dict, branches: dict, number: str = "", branch: str = ""):
        (tmp_path / "state.json").write_text(json.dumps({"pulls": pulls, "branches": branches}))
        (tmp_path / "calls.txt").write_text("")
        env = {"PATH": f"{fake}{os.pathsep}/usr/bin{os.pathsep}/bin", "FAKE_STATE": str(tmp_path / "state.json"),
               "FAKE_CALLS": str(tmp_path / "calls.txt"), "GH_TOKEN": "a-token", "REPOSITORY": REPO, "OWNER": "wens",
               "NUMBER": number, "BRANCH": branch}
        # the shell and its options are those GitHub gives a `run` step
        done = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", str(tmp_path / "step.sh")],
                              capture_output=True, text=True, timeout=60, env=env, cwd=tmp_path)
        calls = [json.loads(line) for line in (tmp_path / "calls.txt").read_text().splitlines()]
        return done, [call for call in calls if "DELETE" in call], calls

    return run


@pytest.mark.posix("a shell script of the CI's Linux jobs")
def test_started_for_a_merged_pull_request_whose_branch_stayed_behind_it_deletes_that_branch(cleanup):
    done, deleted, _ = cleanup({"12": _pull()}, {"sync/packaging-v9.9.9": HEAD}, number="12")
    assert done.returncode == 0 and done.stdout.strip() == "deleted", done.stderr
    assert deleted == [["api", "--method", "DELETE", f"repos/{REPO}/git/refs/heads/sync/packaging-v9.9.9"]]


@pytest.mark.posix("a shell script of the CI's Linux jobs")
@pytest.mark.parametrize("pulls, branches, number, status, says", [
    ({"12": _pull(state="open")}, {"sync/packaging-v9.9.9": HEAD}, "12", 1, "is not closed"),
    ({"12": _pull(repo="someone/example")}, {"sync/packaging-v9.9.9": HEAD}, "12", 1, "not one this workflow deletes"),
    ({"12": _pull(repo=None)}, {"sync/packaging-v9.9.9": HEAD}, "12", 1, "not one this workflow deletes"),
    ({"12": _pull(ref="main")}, {"main": HEAD}, "12", 1, "not one this workflow deletes"),
    ({"12": _pull()}, {"sync/packaging-v9.9.9": "d" * 40}, "12", 1, "has moved since pull request #12 was closed"),
    ({"12": _pull()}, {}, "12", 0, "the branch is gone already"),
    ({"12": _pull(), "13": _pull(state="open")}, {"sync/packaging-v9.9.9": HEAD}, "12", 0, "another open pull request"),
    ({"12": _pull()}, {"sync/packaging-v9.9.9": HEAD}, "13", 1, ""),
    ({"12": _pull()}, {"sync/packaging-v9.9.9": HEAD}, "12; echo x", 1, "not the number of a pull request"),
], ids=["open", "fork", "fork-deleted", "default-branch", "moved", "gone", "used-by-an-open-one", "no-such", "not-a-number"])
def test_started_for_anything_else_it_deletes_nothing(cleanup, pulls, branches, number, status, says):
    done, deleted, calls = cleanup(pulls, branches, number=number)
    assert done.returncode == status and says in done.stdout and deleted == [], (done.stdout, done.stderr)
    if says.startswith("not the number"):
        assert calls == []          # nothing is asked of the API with what was given


@pytest.mark.posix("a shell script of the CI's Linux jobs")
def test_for_a_pull_request_closed_without_being_merged_it_still_deletes_the_branch_the_event_names(cleanup):
    done, deleted, calls = cleanup({}, {"claude/a-branch": HEAD}, branch="claude/a-branch")
    assert done.returncode == 0 and done.stdout.strip() == "deleted", done.stderr
    assert deleted == [["api", "--method", "DELETE", f"repos/{REPO}/git/refs/heads/claude/a-branch"]]
    assert not any(call[1].startswith(f"repos/{REPO}/pulls/") for call in calls)      # no pull request is read
    done, deleted, _ = cleanup({"3": _pull(state="open", ref="claude/a-branch")}, {"claude/a-branch": HEAD},
                               branch="claude/a-branch")
    assert done.returncode == 0 and "another open pull request" in done.stdout and deleted == []


SEARCH_GH = r'''#!%s
import json, os, subprocess, sys
state = json.load(open(os.environ["FAKE_STATE"]))
args = sys.argv[1:]
with open(os.environ["FAKE_CALLS"], "a") as calls:
    calls.write(json.dumps(args) + "\n")
assert sys.stdin.read() == "", "it took the list of branches the loop reads"
if args[:2] == ["workflow", "run"]:
    sys.exit(0)
assert args[0] == "api" and "DELETE" not in args, args
path = next(a for a in args[1:] if a.startswith("repos/"))[len("repos/%s"):]
if path == "":
    body = {"default_branch": "main"}
elif path.startswith("/branches?"):
    body = [{"name": n, "commit": {"sha": s}} for n, s in state["branches"].items()]
else:
    assert path == "/pulls" and "state=all" in args, args
    head = next(a for a in args if a.startswith("head="))[len("head="):].split(":", 1)[1]
    body = [dict(p, number=int(n)) for n, p in state["pulls"].items() if p["head"]["ref"] == head]
if "--jq" in args:
    sys.exit(subprocess.run(["jq", "-r", args[args.index("--jq") + 1]], input=json.dumps(body), text=True).returncode)
print(json.dumps(body))
''' % (sys.executable, REPO)


@pytest.mark.posix("a shell script of the CI's Linux jobs")
def test_the_search_starts_the_cleanup_for_what_a_closed_pull_request_left_behind_and_for_nothing_else(tmp_path):
    """Dependabot's pull requests are merged with the token of a workflow: GitHub deletes nothing, and says nothing."""
    workflow = yaml.safe_load((ROOT / ".github" / "workflows" / "branch-cleanup.yml").read_text(encoding="utf-8"))
    (step,) = workflow["jobs"]["sweep"]["steps"]
    (tmp_path / "step.sh").write_text(step["run"], encoding="utf-8")
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "gh").write_text(SEARCH_GH, encoding="utf-8")
    (tmp_path / "bin" / "gh").chmod(0o755)
    (tmp_path / "state.json").write_text(json.dumps({
        "branches": {"main": HEAD, "dependabot/uv/one": HEAD, "in-review": HEAD, "moved": "d" * 40, "never-proposed": HEAD,
                     "opened-again": HEAD, "twice": HEAD},
        "pulls": {"7": _pull(ref="dependabot/uv/one"), "8": _pull(state="open", ref="in-review"), "9": _pull(ref="moved"),
                  "10": _pull(ref="opened-again"), "11": _pull(state="open", ref="opened-again"),
                  "12": _pull(ref="twice", sha="e" * 40), "13": _pull(ref="twice")}}))
    env = {"PATH": f"{tmp_path / 'bin'}{os.pathsep}/usr/bin{os.pathsep}/bin", "FAKE_STATE": str(tmp_path / "state.json"),
           "FAKE_CALLS": str(tmp_path / "calls.txt"), "GH_TOKEN": "a-token", "REPOSITORY": REPO, "OWNER": "wens"}
    done = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", str(tmp_path / "step.sh")], capture_output=True,
                          text=True, timeout=60, env=env, cwd=tmp_path, stdin=subprocess.DEVNULL)
    assert done.returncode == 0, done.stderr
    calls = [json.loads(line) for line in (tmp_path / "calls.txt").read_text().splitlines()]
    assert [c for c in calls if c[0] == "workflow"] == [
        ["workflow", "run", "branch-cleanup.yml", "--repo", REPO, "--ref", "main", "-f", f"number={n}"] for n in (7, 13)]
    assert [line for line in done.stdout.splitlines() if line.startswith("kept: ")] == [
        "kept: in-review", "kept: moved", "kept: never-proposed", "kept: opened-again"]
