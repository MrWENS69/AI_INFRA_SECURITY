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
    # an address that is neither https nor this machine is never given to urllib (a file:// one would read a file)
    for address in ("ftp://elsewhere", "file:///etc", "http://example.com"):
        assert macos_verdict.main(["--api", address]) == 2
        assert "not an address this script asks" in capsys.readouterr().err
        with pytest.raises(ValueError):
            macos_verdict.jobs_of(address, "owner/name", "42", "")
    monkeypatch.delenv("GITHUB_RUN_ID")
    assert macos_verdict.main([]) == 2


def test_the_macos_workflow_ends_with_the_job_that_says_how_its_macos_jobs_ended():
    """A run of the macOS workflow that is red says which it was: no machine, or a job that ran and did not pass.
    `continue-on-error` is gone: measured on main, it does not keep a run green when GitHub cancels a job it gave
    no machine to (run 51771912555), and it would have hidden a job that failed."""
    workflows = ROOT / ".github" / "workflows"
    for path in sorted(workflows.glob("*.yml")):
        assert "continue-on-error: ${{ matrix.os == 'macos-latest' }}" not in path.read_text(), path.name
    macos = yaml.safe_load((workflows / "macos.yml").read_text())
    callers = [name for name, job in macos["jobs"].items() if job.get("uses")]
    assert callers == ["formula", "flake", "packages"]
    readers = {name: job for name, job in macos["jobs"].items()
               if any("scripts/macos_verdict.py" in str(step.get("run", "")) for step in job.get("steps") or [])}
    assert list(readers) == ["verdict"]
    reader = readers["verdict"]
    assert reader["if"] == "always()" and reader["needs"] == callers and "ubuntu" in reader["runs-on"]
    assert reader["permissions"] == {"actions": "read", "contents": "read"}
    others = [path.name for path in sorted(workflows.glob("*.yml"))
              if path.name != "macos.yml" and "macos_verdict.py" in path.read_text()]
    assert others == []
