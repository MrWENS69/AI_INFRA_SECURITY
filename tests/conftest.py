import contextlib
import os
import socket
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"
ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def fixtures() -> Path:
    return FIXTURES


SCANNER_FIXTURES = ["checkov.sarif", "prowler-legacy.json", "prowler-ocsf.json", "semgrep.json", "snyk.json", "trivy.json"]


@pytest.fixture
def all_inputs() -> list[Path]:
    """Outputs of the classic scanners (LLM red-team reports have their own tests)."""
    return [FIXTURES / name for name in SCANNER_FIXTURES]


@contextlib.contextmanager
def closed_port():
    """A local port where nothing listens, for as long as the block lasts. The socket stays bound and does not
    listen: a connection to the port is refused, and no server started meanwhile can be given it. A test that
    read a free port and released it before using it had its port given to the lab target it started (#385)."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        yield s.getsockname()[1]


# what a program started with an environment of its own still needs on Windows: without it Python has no sockets there
SYSTEM_ENV = {name: os.environ[name] for name in ("SYSTEMROOT",) if name in os.environ}


def pytest_configure(config):
    config.addinivalue_line("markers", "posix(why): not run on Windows, where what the test starts does not exist")


def pytest_collection_modifyitems(items):
    for item in items if os.name == "nt" else []:
        if mark := item.get_closest_marker("posix"):
            item.add_marker(pytest.mark.skip(reason=f"not on Windows: {mark.args[0]}"))


@pytest.fixture(autouse=True)
def no_pause_between_feed_retries(monkeypatch):
    """A feed download is tried once more after a pause (#384): the tests that fail a source do not wait for it."""
    monkeypatch.setattr("aisec.core.feeds.RETRY_PAUSE", 0)


# ---------------------------------------------------------------- tests that run nowhere (#323)
# In the full run of the CI (AISEC_CI_FULL=1: the "Tests, policies and rules" job with its tools and labs), a test
# may be skipped for one of these reasons only: another job runs it, or no job can and the reason is written
# here. Any other skip fails the run. A test that runs nowhere is then a decision, not an oversight: a whole path
# was in that state (#320), and one of the six tests #323 found had been failing unseen.
SKIPPED_IN_THE_FULL_RUN = {
    "set AISEC_KIND_KUBECONFIG": "kubernetes-deploy.yml, job chart",
    "set AISEC_KYVERNO_KUBECONFIG": "kubernetes-deploy.yml, job kyverno",
    "set AISEC_KYVERNO_LEGACY_KUBECONFIG": "kubernetes-deploy.yml, job kyverno-legacy",
    "set AISEC_GATEKEEPER_KUBECONFIG": "kubernetes-deploy.yml, job gatekeeper",
    "garak not installed or AISEC_RUN_GARAK not set": "security-pipeline.yml, job llm-redteam",
    "set AISEC_RUN_PYRIT=1": "security-pipeline.yml, job llm-redteam",
    "needs trivy on the PATH and AISEC_TRIVY_LIVE=1": "security-pipeline.yml, job security",
    "set AISEC_RUN_TRIVY=1 with a pinned trivy in PATH": "security-pipeline.yml, job security",
    "classifier model not downloaded": "security-pipeline.yml, job llm-redteam (the model is 740 MB, cached)",
    "no local Ollama with": "no job: it takes a local model server and a model of about 1 GB; run by hand "
                            "(docs/GETTING-STARTED.md, input guard)",
}


def undeclared(skipped: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """The (test, reason) pairs of a run that are skipped for a reason that is not declared above."""
    return [(test, reason) for test, reason in skipped
            if not any(reason.startswith(known) for known in SKIPPED_IN_THE_FULL_RUN)]


def _reason(report) -> str:
    longrepr = report.longrepr
    text = longrepr[2] if isinstance(longrepr, tuple) and len(longrepr) == 3 else str(longrepr)
    return text.removeprefix("Skipped: ")


def pytest_sessionfinish(session, exitstatus):
    if not os.getenv("AISEC_CI_FULL"):
        return
    reporter = session.config.pluginmanager.get_plugin("terminalreporter")
    skipped = [(r.nodeid, _reason(r)) for r in (reporter.stats.get("skipped", []) if reporter else [])]
    left = undeclared(skipped)
    if left:
        reporter.write_line("")
        reporter.write_line("Skipped in the full run for a reason tests/conftest.py does not declare (they run nowhere):", red=True)
        for test, reason in left:
            reporter.write_line(f"  {test}: {reason}", red=True)
        session.exitstatus = 1
