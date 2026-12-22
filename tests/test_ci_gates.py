"""A test that only runs under a condition must have a CI job that meets it, or say why none can (#323).

Two guards. The static one: every environment variable the test suite reads is set by a workflow, or is on a
declared list. The other one is in conftest.py and runs in the CI's full run: a skip for an undeclared reason
fails the job. Here its logic is tested, and that it really changes the exit status of a run.
"""
import re
import subprocess
import sys

from conftest import ROOT, SKIPPED_IN_THE_FULL_RUN, undeclared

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
        env = {"PATH": "/usr/bin:/bin", **({"AISEC_CI_FULL": "1"} if full else {})}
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
