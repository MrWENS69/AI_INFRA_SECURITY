"""A test that only runs under a condition must have a CI job that meets it, or say why none can (#323).

Two guards. The static one: every environment variable the test suite reads is set by a workflow, or is on a
declared list. The other one is in conftest.py and runs in the CI's full run: a skip for an undeclared reason
fails the job. Here its logic is tested, and that it really changes the exit status of a run.
"""
import json
import re
import shutil
import subprocess
import sys

import pytest
import yaml
from conftest import ROOT, SKIPPED_IN_THE_FULL_RUN, SYSTEM_ENV, undeclared

READ = re.compile(r'''(?:getenv|environ\.get|environ)\s*[\(\[]\s*["\'](AISEC_[A-Z0-9_]+)["\']''')
# read by the tests and set by no workflow, on purpose
NOT_SET_IN_CI = {"AISEC_MODELS_DIR": "optional: another folder for the guard classifier model; the CI uses the default one"}


def test_every_variable_the_tests_read_is_set_by_a_workflow():
    read: dict[str, set[str]] = {}
    for path in sorted((ROOT / "tests").glob("*.py")):
        for name in READ.findall(path.read_text()):
            read.setdefault(name, set()).add(path.name)
    workflows = "\n".join(p.read_text() for p in sorted((ROOT / ".github" / "workflows").glob("*.yml")))
    missing = {name: sorted(files) for name, files in read.items()
               if name not in NOT_SET_IN_CI and not re.search(rf"\b{name}\b", workflows)}
    assert missing == {}, f"read by the tests and set by no workflow, so the tests behind them run nowhere: {missing}"
    assert len(read) >= 20, "the pattern no longer finds the variables the tests read"
    # the declared list holds nothing that a workflow sets, or that no test reads any more
    assert all(name in read and not re.search(rf"\b{name}\b", workflows) for name in NOT_SET_IN_CI)


def test_a_skip_is_declared_by_the_start_of_its_reason():
    skipped = [("tests/test_kind_kyverno.py::test_x", "set AISEC_KYVERNO_KUBECONFIG (kind with Kyverno installed)"),
               ("tests/test_new.py::test_y", "set AISEC_SOMETHING_NEW=1"),
               ("tests/test_package_versions.py::test_z", "rpm is not installed")]
    assert undeclared(skipped) == skipped[1:]
    assert undeclared([]) == []
    # each declared reason says which job runs the test, or that none does
    assert all(where.startswith(("kubernetes-deploy.yml, job ", "security-pipeline.yml, job ", "no job: "))
               for where in SKIPPED_IN_THE_FULL_RUN.values())
    # and each job named there exists in that workflow
    for where in SKIPPED_IN_THE_FULL_RUN.values():
        if not where.startswith("no job"):
            workflow, job = re.match(r"([\w-]+\.yml), job ([\w-]+)", where).groups()
            assert re.search(rf"^  {job}:$", (ROOT / ".github" / "workflows" / workflow).read_text(), re.M), where


def test_in_the_full_run_an_undeclared_skip_fails_the_run(tmp_path):
    def sample(*tests: tuple[str, str]) -> str:
        """A test file: (name, reason) is a test skipped by its marker for that reason, (name, "") one that runs."""
        lines = ["import pytest", ""]
        for name, reason in tests:
            lines += ["", *([f"@pytest.mark.skipif(True, reason={reason!r})"] if reason else []), f"def {name}():", "    pass", ""]
        return "\n".join(lines)

    (tmp_path / "conftest.py").write_text((ROOT / "tests" / "conftest.py").read_text())
    (tmp_path / "test_sample.py").write_text(sample(("test_declared", "set AISEC_KIND_KUBECONFIG (kind)"), ("test_runs", "")))

    def run(full: bool) -> subprocess.CompletedProcess:
        env = {"PATH": "/usr/bin:/bin", **SYSTEM_ENV, **({"AISEC_CI_FULL": "1"} if full else {})}
        return subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", str(tmp_path)],
                              capture_output=True, text=True, timeout=120, env=env, cwd=tmp_path)
    assert run(full=True).returncode == 0       # a declared skip is fine
    inner = "\n".join(["", "", "def test_inner():", "    pytest.skip('skipped from inside')", ""])
    (tmp_path / "test_sample.py").write_text(sample(("test_dead", "needs a thing nobody installs")) + inner)
    assert run(full=False).returncode == 0      # outside the full run nothing changes
    got = run(full=True)
    assert got.returncode == 1, got.stdout
    assert "test_sample.py::test_dead: needs a thing nobody installs" in got.stdout
    assert "test_sample.py::test_inner: skipped from inside" in got.stdout


def test_every_download_is_tried_again_whatever_the_error():
    """`curl --retry` alone tries again after a timeout or an HTTP 5xx, not after a connection that is reset: seen
    in the CI (exit 35, a job lost in seven seconds) and reproduced against a local server that resets (exit 56, one
    connection). Every download of the workflows, the lab scripts and the image definition carries the three options
    (#424, #449). A request to the machine itself (a lab that is starting) is not a download."""
    options = ("--retry 3", "--retry-delay 5", "--retry-all-errors")
    files = [*sorted((ROOT / ".github" / "workflows").glob("*.yml")), ROOT / "action.yml",
             ROOT / "deploy" / "Containerfile", *sorted((ROOT / "lab").rglob("*.sh"))]
    calls = [(path.relative_to(ROOT), number, line) for path in files if path.is_file()
             for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
             if re.search(r"\bcurl\s+-", line)]
    downloads = [call for call in calls if not re.search(r"https?://(127\.0\.0\.1|localhost)\b", call[2])]
    assert len(downloads) >= 30                                         # the rule looks at something
    bare = [f"{path}:{number}" for path, number, line in downloads if not all(option in line for option in options)]
    assert not bare, f"downloads that are not tried again on every error: {', '.join(bare)}"
    # a download made with another tool would escape the rule
    other = [str(path.relative_to(ROOT)) for path in files if path.is_file()
             and re.search(r"\bwget\s|Invoke-WebRequest|Invoke-RestMethod", path.read_text(encoding="utf-8"))]
    assert not other, f"downloads made without curl: {', '.join(other)}"


@pytest.mark.posix("a shell script of the CI's Linux jobs")
def test_an_image_pull_is_tried_again_when_the_registry_does_not_answer(tmp_path):
    """#478. A job failed on a change that touched no code: the runner could not resolve the registry once while
    `docker run` pulled a pinned image. `scripts/pull_image.sh` pulls first and tries again; here it runs against
    an engine that fails a given number of times."""
    engine = tmp_path / "engine"
    engine.write_text("#!/bin/sh\n"
                      "# a container engine that fails its first $FAIL pulls, and records what it was asked\n"
                      "echo \"$@\" >> \"$CALLS\"\n"
                      "n=$(wc -l < \"$CALLS\")\n"
                      "[ \"$n\" -gt \"$FAIL\" ]\n")
    engine.chmod(0o755)

    def pull(fail: int, *images: str):
        calls = tmp_path / f"calls-{fail}-{len(images)}"
        calls.write_text("")
        got = subprocess.run(["bash", str(ROOT / "scripts" / "pull_image.sh"), *images], capture_output=True, text=True, timeout=60,
                             env={"PATH": "/usr/bin:/bin", "CONTAINER_ENGINE": str(engine), "PULL_PAUSE": "0",
                                  "CALLS": str(calls), "FAIL": str(fail)})
        return got, calls.read_text().splitlines()

    pinned = "registry.example.com/tool:1.2@sha256:" + "a" * 64
    got, calls = pull(0, pinned)
    assert got.returncode == 0 and calls == [f"pull -q {pinned}"]           # pulled as given: the pin stays
    got, calls = pull(2, pinned)                                            # two failures, then it answers
    assert got.returncode == 0 and len(calls) == 3
    assert "pull of " + pinned + " failed (try 1 of 3)" in got.stderr and "try 2 of 3" in got.stderr
    got, calls = pull(3, pinned)                                            # it never answers: said, and the job stops
    assert got.returncode == 1 and len(calls) == 3 and f"could not pull {pinned} after 3 tries" in got.stderr
    got, calls = pull(1, "one:1", "two:2")                                  # each image has its own three tries
    assert got.returncode == 0 and calls == ["pull -q one:1", "pull -q one:1", "pull -q two:2"]
    assert pull(0)[0].returncode == 2                                       # no image: a usage error, not a success


def test_a_job_pulls_a_pinned_image_with_the_script_before_it_runs_it():
    """#478. In a workflow, an image the job does not build is pulled by `scripts/pull_image.sh` before the step
    that runs it, and never by a bare `docker pull`. The image `aisec scan zap` runs is one of them: aisec pulls it
    itself otherwise, once."""
    seen = 0
    for path in sorted((ROOT / ".github" / "workflows").glob("*.yml")):
        workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
        for name, job in (workflow.get("jobs") or {}).items():
            text = "\n".join(str(step.get("run") or "") for step in job.get("steps") or [])
            where = f"{path.name}, job {name}"
            assert not re.search(r"\bdocker\s+pull\b", text), f"{where}: a bare docker pull, use scripts/pull_image.sh"
            # a command, with the lines it continues on (a line break after a backslash)
            for run in re.finditer(r"\bdocker\s+run\b(?:[^\n]|(?<=\\)\n)*", text):
                for image in re.findall(r'"\$[A-Za-z_]*(?:IMAGE|image)"', run.group(0)):
                    seen += 1
                    before = text[:run.start()]
                    assert re.search(r"scripts/pull_image\.sh[^\n]*" + re.escape(image), before), (
                        f"{where}: {image} is run before scripts/pull_image.sh pulled it")
            zap = text.find("aisec scan zap")
            if zap != -1:
                seen += 1
                assert "scripts/pull_image.sh" in text[:zap] and "zap.IMAGE" in text[:zap], (
                    f"{where}: aisec scan zap runs before its image was pulled by scripts/pull_image.sh")
    assert seen >= 6                                                        # the rule looks at something


# the jobs that may use the token of the repository's sync GitHub App (#487, #488): workflow file -> job
SYNC_JOBS = {"sync-packaging.yml": "open", "nix.yml": "update"}


def test_the_token_of_the_sync_app_is_made_in_two_jobs_and_only_opens_a_pull_request():
    """#487, #488. The App's private key is a secret of the repository. It is named in the two jobs that open the
    pull request of a synchronisation and nowhere else; those jobs cannot run for a pull request, and only in this
    repository (a fork has no such secret); the token is asked for contents and pull requests, for this repository
    alone, and is given to one step, which runs scripts/open_sync_pr.py. Nothing approves or merges with it."""
    names = ("SYNC_APP_ID", "SYNC_APP_PRIVATE_KEY")
    seen = []
    for path in sorted((ROOT / ".github" / "workflows").glob("*.yml")):
        text = path.read_text(encoding="utf-8")
        workflow = yaml.safe_load(text)
        for name, job in (workflow.get("jobs") or {}).items():
            dumped = yaml.safe_dump(job)
            if not any(secret in dumped for secret in names):
                continue
            where = f"{path.name}, job {name}"
            assert SYNC_JOBS.get(path.name) == name, f"{where}: not a job that may use the sync App"
            seen.append(path.name)
            condition = str(job.get("if") or "")
            assert "github.repository == 'MrWENS69/AI_INFRA_SECURITY'" in condition, f"{where}: runs outside this repository"
            # never for a pull request: the workflow has no such trigger, or the job names the events it runs for
            triggers = workflow.get(True) or workflow.get("on") or {}
            if "pull_request" in triggers:
                assert "github.event_name == 'schedule' || github.event_name == 'workflow_dispatch'" in condition, where
            assert job.get("permissions") == {"contents": "read"}, f"{where}: the default token only reads"
            steps = job.get("steps") or []
            mint = [s for s in steps if str(s.get("uses") or "").startswith("actions/create-github-app-token@")]
            assert len(mint) == 1, where
            assert re.fullmatch(r"actions/create-github-app-token@[0-9a-f]{40}", mint[0]["uses"]), f"{where}: not pinned by commit"
            assert mint[0]["with"] == {"app-id": "${{ secrets.SYNC_APP_ID }}", "private-key": "${{ secrets.SYNC_APP_PRIVATE_KEY }}",
                                       "permission-contents": "write", "permission-pull-requests": "write"}, where
            # the secrets are given to that step alone, and its token to one step, which opens the pull request
            assert [s for s in steps if any(secret in yaml.safe_dump(s) for secret in names)] == mint, where
            token = "${{ steps." + mint[0]["id"] + ".outputs.token }}"
            users = [s for s in steps if token in yaml.safe_dump(s)]
            assert len(users) == 1 and users[0].get("env") == {"GH_TOKEN": token}, where
            run = str(users[0].get("run") or "")
            assert run.lstrip().startswith("python3 scripts/open_sync_pr.py --branch ") and ".github/workflows" not in run, where
            assert not re.search(r"\bgh\s|/merge\b|reviews|approve", run), f"{where}: the token does more than open a pull request"
        # outside those jobs the names appear only in the comments that explain them
        code = "\n".join(line.split("#", 1)[0] for line in text.splitlines())
        assert sum(code.count(secret) for secret in names) == (2 if path.name in SYNC_JOBS else 0), path.name
    assert sorted(seen) == sorted(SYNC_JOBS)
    # the release workflow starts the pull request of its packaging files and holds none of this itself: its job
    # may start a workflow, and does it for the one above
    release = yaml.safe_load((ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8"))["jobs"]["sync-packaging"]
    assert release["permissions"] == {"actions": "write"} and release["needs"] == "release"
    (start,) = release["steps"]
    assert start["run"] == 'gh workflow run sync-packaging.yml --repo "$GITHUB_REPOSITORY" --ref main -f version="$VERSION"'
    assert start["env"] == {"GH_TOKEN": "${{ github.token }}", "VERSION": "${{ needs.release.outputs.version }}"}
    # the commit carries no identity written here: without an author and a committer, it is the App's own
    script = (ROOT / "scripts" / "open_sync_pr.py").read_text(encoding="utf-8")
    assert '"author"' not in script and '"committer"' not in script


def test_a_finding_the_code_marks_with_its_reason_is_not_uploaded_as_an_alert(tmp_path):
    """#491. Semgrep writes a finding that a `nosemgrep` marker covers in its SARIF, with a suppression, and GitHub
    shows it as an open alert all the same. The pipeline drops those before the upload; the filter of the workflow
    is run here on a small report: the marked result goes, the other stays."""
    text = (ROOT / ".github" / "workflows" / "security-pipeline.yml").read_text(encoding="utf-8")
    found = re.search(r"jq '([^']+)' sarif/semgrep\.sarif > sarif/semgrep\.kept\n\s+mv sarif/semgrep\.kept sarif/semgrep\.sarif", text)
    assert found, "the Semgrep step no longer filters what the code marks"
    if shutil.which("jq") is None:
        pytest.skip("jq is not installed")
    report = tmp_path / "semgrep.sarif"
    report.write_text(json.dumps({"runs": [{"tool": {"driver": {"name": "Semgrep OSS"}}, "results": [
        {"ruleId": "marked", "suppressions": [{"kind": "inSource"}]}, {"ruleId": "open"},
        {"ruleId": "open-too", "suppressions": []}]}]}))
    out = subprocess.run(["jq", found[1], str(report)], capture_output=True, text=True, check=True).stdout
    kept = json.loads(out)["runs"][0]
    assert [result["ruleId"] for result in kept["results"]] == ["open", "open-too"] and kept["tool"]["driver"]["name"] == "Semgrep OSS"


def test_the_workflow_that_deletes_a_branch_only_deletes_the_branch_of_a_closed_pull_request_of_this_repository():
    """#495, #508. One job may delete a branch: the one of a closed pull request. For the event of a pull request
    it runs when that pull request was not merged, for a branch of this repository alone, never the default branch.
    Started by hand or by the workflow that merged a pull request, it is given a number and nothing else, and its
    script reads the pull request from the API: closed, a branch of this repository, not the default one, not moved
    since (`tests/test_branch_cleanup.py` runs that script). Its token writes contents and nothing else; it reads no
    secret and checks out nothing; and what comes from outside reaches the shell through the environment."""
    workflow = yaml.safe_load((ROOT / ".github" / "workflows" / "branch-cleanup.yml").read_text(encoding="utf-8"))
    triggers = workflow.get(True) or workflow.get("on")
    assert set(triggers) == {"pull_request", "workflow_dispatch", "schedule"} and triggers["pull_request"] == {"types": ["closed"]}
    assert list(triggers["workflow_dispatch"]["inputs"]) == ["number"]
    assert workflow["permissions"] == {} and list(workflow["jobs"]) == ["delete", "sweep"]
    job = workflow["jobs"]["delete"]
    condition = " ".join(str(job["if"]).split())
    assert condition == ("github.event_name == 'workflow_dispatch' "
                         "|| (github.event_name == 'pull_request' && github.event.pull_request.merged == false "
                         "&& github.event.pull_request.head.repo.full_name == github.repository "
                         "&& github.event.pull_request.head.ref != github.event.repository.default_branch)")
    assert job["permissions"] == {"contents": "write"}
    (step,) = job["steps"]
    assert "uses" not in step and "secrets." not in yaml.safe_dump(job)
    assert step["env"]["BRANCH"] == "${{ github.event.pull_request.head.ref }}" and "${{" not in step["run"]
    assert step["env"]["NUMBER"] == "${{ inputs.number }}"
    run = step["run"]
    assert run.count("--method DELETE") == 1 and '"repos/$REPOSITORY/git/refs/heads/$ref"' in run
    # started for a number, each condition comes before the deletion
    for condition in ('"$state" != "closed"', '"$from" != "$REPOSITORY"', '"$BRANCH" = "$default"', '"$tip" != "$head"'):
        assert 0 < run.index(condition) < run.index("--method DELETE"), condition
    # the search that runs on a schedule cannot delete a branch: it starts the job above, by the number of a pull request
    sweep = workflow["jobs"]["sweep"]
    assert sweep["if"].startswith("github.event_name == 'schedule' && ") and "secrets." not in yaml.safe_dump(sweep)
    assert sweep["permissions"] == {"actions": "write", "contents": "read", "pull-requests": "read"}
    (search,) = sweep["steps"]
    assert "uses" not in search and "DELETE" not in search["run"] and "${{" not in search["run"]
    # it is the only place of the repository's workflows where a branch is deleted
    for path in sorted((ROOT / ".github" / "workflows").glob("*.yml")):
        if path.name != "branch-cleanup.yml":
            text = path.read_text(encoding="utf-8")
            assert not re.search(r"DELETE[^\n]*git/refs|push[^\n]*--delete", text), path.name
    # the job that merges a pull request with its own token starts it for that pull request, by its number
    approve = yaml.safe_load((ROOT / ".github" / "workflows" / "sync-packaging.yml").read_text(encoding="utf-8"))["jobs"]["approve"]
    last = approve["steps"][-1]
    assert last["run"] == 'gh workflow run branch-cleanup.yml --repo "$GITHUB_REPOSITORY" --ref main -f number="$NUMBER"'
    assert last["env"] == {"NUMBER": "${{ needs.open.outputs.number }}"}


def test_one_job_approves_a_pull_request_of_the_repository_and_only_after_the_script_that_checks_it_again():
    """#501. The pull request a release's synchronisation opened is approved and merged by the job that follows
    the one which opened it, with the token of that job: no secret, never the App's token. What it may write is the
    merge and the approval; it runs one script, which holds the conditions, on the commit the first job created and
    on the files of the release downloaded again; and the checks it waits for exist under those names. No other
    workflow runs that script."""
    workflows = ROOT / ".github" / "workflows"
    workflow = yaml.safe_load((workflows / "sync-packaging.yml").read_text(encoding="utf-8"))
    job = workflow["jobs"]["approve"]
    assert job["needs"] == "open" and job["if"] == "needs.open.outputs.changed == 'true'"
    assert job["permissions"] == {"contents": "write", "pull-requests": "write", "checks": "read", "actions": "write"}
    dumped = yaml.safe_dump(job)
    assert "secrets." not in dumped and "steps.app" not in dumped and "create-github-app-token" not in dumped
    assert job["env"] == {"VERSION": "${{ inputs.version }}", "GH_TOKEN": "${{ github.token }}"}
    assert workflow["jobs"]["open"]["outputs"] == {name: "${{ steps.opened.outputs." + name + " }}"
                                                   for name in ("changed", "number", "commit")}
    runs = [str(step.get("run") or "") for step in job["steps"]]
    (approval,) = [run for run in runs if "approve_sync_pr.py" in run]
    assert '--number "$NUMBER" --version "$VERSION" --commit "$COMMIT"' in approval and '--assets "$RUNNER_TEMP/release"' in approval
    assert "${{" not in "".join(runs)        # what the first job gave reaches the shell through the environment
    assert runs.index(approval) > next(i for i, run in enumerate(runs) if "gh release download" in run)
    # the checks it requires are jobs that exist, under those very names
    required = re.findall(r'--require "([^"]+)"', approval)
    names = set()
    for path in sorted(workflows.glob("*.yml")):
        for other in (yaml.safe_load(path.read_text(encoding="utf-8")).get("jobs") or {}).values():
            names.add(str(other.get("name") or ""))
    assert len(required) == 4
    for name in required:
        assert name in names or any(n.split(" (${{")[0] == name.split(" (")[0] for n in names), name
    for path in sorted(workflows.glob("*.yml")):
        if path.name != "sync-packaging.yml":
            assert "approve_sync_pr.py" not in path.read_text(encoding="utf-8"), path.name


# The systems a workflow may ask for when the event is a pull request (#502). Linux carries the two required checks
# and runs for every pull request; a workflow that is not named here asks for Linux alone.
ON_A_PULL_REQUEST = {"windows-probe.yml": {"windows"}, "published.yml": {"linux", "windows"}}
# what the Windows set shares with Linux: it starts Windows on main, not for a pull request
SHARED_WITH_LINUX = ("aisec/collectors/host/linux.py", "aisec/commands/recon.py", "aisec/ingest/host.py",
                     "aisec/core/host_access.py", "aisec/paths/host.py", "scripts/host_paths_check.py")


def test_each_system_starts_for_a_pull_request_only_on_what_can_break_it():
    """#502. The checks are split by system so that none holds the others back. For a pull request: Linux always,
    Windows from the two workflows named above and no other, macOS never. The Windows set starts for a pull request
    on Windows' own files only; the files it shares with Linux start it on main, and it runs weekly. And on main a
    run that waits for a Windows or macOS machine is not cancelled by the next merge."""
    machine = re.compile(r"\b(ubuntu|windows|macos)-[a-z0-9.-]+")
    for path in sorted((ROOT / ".github" / "workflows").glob("*.yml")):
        workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
        triggers = workflow.get(True) or workflow.get("on") or {}
        every_event, for_a_pull_request = set(), set()
        for job in (workflow.get("jobs") or {}).values():
            asked = yaml.safe_dump({"runs-on": job.get("runs-on"), "strategy": job.get("strategy")}, width=10_000)
            asked = asked.replace("\\\n", "").replace('\\"', '"')
            every_event |= {found[1] for found in machine.finditer(asked)}
            if "github.event_name != 'pull_request'" not in str(job.get("if") or ""):
                for_a_pull_request |= {found[1] for found in machine.finditer(_for_a_pull_request(asked))}
        systems = {{"ubuntu": "linux"}.get(name, name) for name in for_a_pull_request}
        if "pull_request" in triggers:
            assert systems <= ON_A_PULL_REQUEST.get(path.name, {"linux"}), f"{path.name}: {sorted(systems)} for a pull request"
        if every_event & {"windows", "macos"}:
            assert workflow["concurrency"]["cancel-in-progress"] == "${{ github.event_name == 'pull_request' }}", path.name
    windows = yaml.safe_load((ROOT / ".github" / "workflows" / "windows-probe.yml").read_text(encoding="utf-8"))
    triggers = windows.get(True) or windows.get("on")
    asked_for = triggers["pull_request"]["paths"]
    assert all("windows" in name or name == "aisec/core/msrc.py" for name in asked_for), asked_for
    assert set(triggers["push"]["paths"]) == set(asked_for) | set(SHARED_WITH_LINUX) and triggers["push"]["branches"] == ["main"]
    assert triggers.get("schedule") and "workflow_dispatch" in triggers, "the Windows set runs weekly and by hand too"


# A list of machines that depends on the event (#493) or on whether the workflow was called for macOS (#661).
PER_EVENT = re.compile(r"\$\{\{\s*fromJSON\(github\.event_name == 'pull_request'\s*&&\s*'(\[.*?\])'\s*\|\|\s*'(\[.*?\])'\)\s*\}\}", re.S)
FOR_MACOS = re.compile(r"\$\{\{\s*fromJSON\(inputs\.macos\s*&&\s*'(\[.*?\])'\s*\|\|\s*'(\[.*?\])'\)\s*\}\}", re.S)


def _for_a_pull_request(asked: str) -> str:
    """The machines a job asks for when a pull request starts its workflow: the first list of an expression on the
    event, and the second one of an expression on `inputs.macos`, which no pull request sets."""
    return FOR_MACOS.sub(lambda m: m[2], PER_EVENT.sub(lambda m: m[1], asked))


def test_no_job_that_runs_for_a_pull_request_asks_for_a_macos_machine():
    """#493, #661. GitHub's macOS machines can wait for hours, and one that never comes is a job cancelled after
    fifteen minutes, which turns its run red. So a job asks for a macOS machine only when its workflow is called
    with `macos: true`; one workflow calls that way, macos.yml, and no pull request starts it. A run that is red
    for lack of a macOS machine is then a run named macOS, and never one that also holds Linux or Windows jobs.
    Such a job is never turned into one that passes without running: `runs-on` is the machine the matrix names."""
    seen, callers = 0, {}
    for path in sorted((ROOT / ".github" / "workflows").glob("*.yml")):
        workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
        triggers = workflow.get(True) or workflow.get("on") or {}
        for name, job in (workflow.get("jobs") or {}).items():
            if (job.get("with") or {}).get("macos"):
                callers.setdefault(path.name, []).append(str(job.get("uses")))
            asked = yaml.safe_dump({"runs-on": job.get("runs-on"), "strategy": job.get("strategy")}, width=10_000)
            asked = asked.replace("\\\n", "").replace('\\"', '"')
            if "macos" not in asked.lower():
                continue
            seen += 1
            where = f"{path.name}, job {name}"
            lists = FOR_MACOS.findall(asked)
            assert lists, f"{where}: asks for a macOS machine without being called for it"
            for when_called, otherwise in lists:
                assert "macos" in when_called.lower() and "ubuntu" not in when_called.lower(), where
                assert "macos" not in otherwise.lower(), f"{where}: a pull request would wait for a macOS machine"
            assert "macos" not in FOR_MACOS.sub("", asked).lower(), where
            assert "macos" not in _for_a_pull_request(asked).lower(), where
            assert str(job.get("runs-on")).strip() in ("${{ matrix.os }}",), f"{where}: the machine is the one the matrix names"
            assert triggers["workflow_call"]["inputs"]["macos"] == {"type": "boolean", "default": False}, where
            assert "inputs.macos" in workflow["concurrency"]["group"], f"{where}: a Linux run never waits behind a macOS one"
    assert seen == 4        # nix (1), homebrew (1), published (2): the jobs that build or install on macOS
    assert callers == {"macos.yml": ["$/.github/workflows/homebrew.yml", "$/.github/workflows/nix.yml",
                                     "$/.github/workflows/published.yml"]}
    macos = yaml.safe_load((ROOT / ".github" / "workflows" / "macos.yml").read_text(encoding="utf-8"))
    triggers = macos.get(True) or macos.get("on")
    assert set(triggers) == {"push", "schedule", "workflow_dispatch"} and triggers["push"]["branches"] == ["main"]
    assert macos["concurrency"]["cancel-in-progress"] is False      # a run that waits for a machine is left to finish
    # the weekly job that opens a pull request with the token of the sync App is not started a second time from there
    nix = yaml.safe_load((ROOT / ".github" / "workflows" / "nix.yml").read_text(encoding="utf-8"))
    assert nix["jobs"]["update"]["if"].endswith("&& !inputs.macos")


def test_no_workflow_runs_on_pull_request_target_or_decides_on_the_actor():
    """#461. The repository is public and has forks. `pull_request_target` runs with the rights of the repository
    on a pull request anyone can open, and `github.actor` is whoever caused the event, not the author of the pull
    request: on a pull request from a fork it can be a bot while the changes are someone else's. The auto-merge of
    Dependabot was written with both; GitHub's own example checks the author and the repository, on `pull_request`.
    Using the actor as a value (the user name of a registry login) decides nothing and is left alone."""
    workflows = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
    assert len(workflows) >= 14
    for path in workflows:
        text = path.read_text(encoding="utf-8")
        code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
        assert "pull_request_target" not in code, f"{path.name} runs on pull_request_target"
        decided = [line.strip() for line in code.splitlines()
                   if re.search(r"\bif:", line) and re.search(r"github\.(triggering_)?actor\b", line)]
        assert not decided, f"{path.name} decides on the actor of the event: {decided}"
    auto = (ROOT / ".github" / "workflows" / "dependabot-auto-merge.yml").read_text(encoding="utf-8")
    assert ("if: github.event.pull_request.user.login == 'dependabot[bot]' "
            "&& github.repository == 'MrWENS69/AI_INFRA_SECURITY'") in auto
    assert re.search(r"(?m)^permissions: \{\}$", auto) and "actions/checkout" not in auto and "secrets." not in auto
