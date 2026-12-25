"""A macOS job that GitHub gives no machine does not turn its run red; one that ran and failed does (#661)."""
import importlib.util
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("macos_verdict", ROOT / "scripts" / "macos_verdict.py")
macos_verdict = importlib.util.module_from_spec(spec)
spec.loader.exec_module(macos_verdict)

# What GitHub's API said of the job "brew install (macos-latest)" of the release commit of v0.7.8, which waited
# fifteen minutes for a machine and got none: cancelled, no runner, no step.
NO_MACHINE = {"name": "brew install (macos-latest)", "status": "completed", "conclusion": "cancelled",
              "runner_name": "", "steps": [], "labels": ["macos-latest"]}
LINUX = {"name": "brew install (ubuntu-latest)", "status": "completed", "conclusion": "success",
         "runner_name": "GitHub Actions 7", "steps": [{"name": "Set up job", "conclusion": "success"}],
         "labels": ["ubuntu-latest"]}


def _job(conclusion, runner="GitHub Actions 3", steps=(("Set up job", "success"),), **more) -> dict:
    return {"name": "From PyPI (macos-latest)", "status": "completed", "conclusion": conclusion, "runner_name": runner,
            "steps": [{"name": n, "conclusion": c} for n, c in steps], "labels": ["macos-latest"], **more}


@pytest.mark.parametrize("job, said, failed", [
    (NO_MACHINE, "GitHub gave it no machine: not run", False),
    (_job("success"), "ran and passed", False),
    (_job("failure", steps=(("Set up job", "success"), ("brew install", "failure"))), "ran and did not pass (failure)", True),
    (_job("timed_out"), "ran and did not pass (timed_out)", True),
    # stopped once it had a machine: something ran and did not finish, which is not "no machine"
    (_job("cancelled"), "ran and did not pass (cancelled)", True),
    (_job("cancelled", runner="", steps=(("Set up job", "success"),)), "ran and did not pass (cancelled)", True),
    (_job("skipped", runner="", steps=()), "skipped", False),
    (_job(None, status="in_progress"), "not finished (in_progress)", False),
])
def test_what_is_said_of_a_macos_job(job, said, failed):
    assert macos_verdict.verdict(job) == (said, failed)
    assert macos_verdict.is_macos(job) and not macos_verdict.is_macos(LINUX)


@pytest.fixture
def github(monkeypatch):
    """A stand-in for the jobs of a run, on this machine: what it is asked, and what it answers."""
    state = {"jobs": [], "asked": [], "status": 200}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            state["asked"].append((self.path, self.headers.get("Authorization")))
            body = json.dumps({"jobs": state["jobs"]}).encode()
            self.send_response(state["status"])
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("GITHUB_API_URL", f"http://127.0.0.1:{server.server_port}")
    monkeypatch.setenv("GITHUB_REPOSITORY", "owner/name")
    monkeypatch.setenv("GITHUB_RUN_ID", "42")
    monkeypatch.setenv("GITHUB_TOKEN", "made-for-this-test")
    yield state
    server.shutdown()


def test_a_run_whose_macos_job_got_no_machine_passes_and_says_so(github, capsys):
    github["jobs"] = [NO_MACHINE, LINUX]
    assert macos_verdict.main([]) == 0
    out = capsys.readouterr().out
    assert "brew install (macos-latest): GitHub gave it no machine: not run" in out
    assert "::notice title=macOS not run::" in out and "is not verified for this run" in out
    assert "ubuntu" not in out                                   # the other systems are not this script's
    assert github["asked"] == [("/repos/owner/name/actions/runs/42/jobs?per_page=100&page=1", "Bearer made-for-this-test")]


def test_a_macos_job_that_ran_and_failed_fails_the_run(github, capsys):
    github["jobs"] = [_job("failure"), NO_MACHINE, LINUX]
    assert macos_verdict.main([]) == 1
    out = capsys.readouterr().out
    assert "::error title=macOS job failed::From PyPI (macos-latest): ran and did not pass (failure)" in out
    assert "brew install (macos-latest): GitHub gave it no machine: not run" in out


def test_a_run_with_no_macos_job_and_a_run_that_cannot_be_read(github, capsys, monkeypatch):
    github["jobs"] = [LINUX]
    assert macos_verdict.main([]) == 0 and "no macOS job in this run" in capsys.readouterr().out
    github["status"] = 500                                       # not read is not "nothing failed"
    assert macos_verdict.main([]) == 2 and "could not be read" in capsys.readouterr().err
    assert macos_verdict.main(["--api", "ftp://elsewhere"]) == 2
    monkeypatch.delenv("GITHUB_RUN_ID")
    assert macos_verdict.main([]) == 2


def test_every_job_that_can_ask_for_a_macos_machine_may_end_without_one_and_is_read_by_the_verdict():
    """The two halves go together: the job may end without failing its run, and a job after it fails the run when
    the macOS job ran and did not pass. One without the other hides a failure, or keeps the run red for nothing."""
    seen = 0
    for path in sorted((ROOT / ".github" / "workflows").glob("*.yml")):
        workflow = yaml.safe_load(path.read_text())
        jobs = workflow.get("jobs") or {}
        asking = [name for name, job in jobs.items() if "macos" in json.dumps(job.get("strategy") or {}).lower()
                  or "macos" in str(job.get("runs-on", "")).lower()]
        if not asking:
            continue
        seen += len(asking)
        readers = [job for job in jobs.values()
                   if any("scripts/macos_verdict.py" in str(step.get("run", "")) for step in job.get("steps") or [])]
        assert len(readers) == 1, f"{path.name}: one job reads how the macOS jobs ended"
        reader = readers[0]
        assert "always()" in str(reader.get("if")) and "ubuntu" in str(reader["runs-on"]), path.name
        assert (reader.get("permissions") or {}).get("actions") == "read", path.name
        needs = reader.get("needs") if isinstance(reader.get("needs"), list) else [reader.get("needs")]
        for name in asking:
            assert name in needs, f"{path.name}: the verdict waits for {name}"
            assert jobs[name].get("continue-on-error") == "${{ matrix.os == 'macos-latest' }}", f"{path.name}: {name}"
    assert seen == 4, seen          # Homebrew formula, Nix flake, and the two jobs of the published packages
