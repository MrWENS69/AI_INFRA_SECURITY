"""scripts/update_pins.py: pinned versions and checksums move together, never too early, never to a denied release."""
import importlib.util
import re
import shutil
import sys
from datetime import datetime, timedelta, timezone

import pytest
from conftest import FIXTURES

ROOT = FIXTURES.parents[1]
spec = importlib.util.spec_from_file_location("update_pins", ROOT / "scripts" / "update_pins.py")
pins = importlib.util.module_from_spec(spec)
sys.modules["update_pins"] = pins          # dataclasses look their module up there
spec.loader.exec_module(pins)
NOW = datetime(2026, 12, 21, tzinfo=timezone.utc)
FILES = [".github/workflows/security-pipeline.yml", ".github/workflows/image.yml", ".github/workflows/kubernetes-deploy.yml",
         ".github/workflows/release.yml", ".github/workflows/scheduled-scan.yml", "deploy/Containerfile", "action.yml"]


@pytest.fixture
def repo(tmp_path):
    for f in FILES:
        (tmp_path / f).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / f, tmp_path / f)
    return tmp_path


def tool(name):
    return next(t for t in pins.TOOLS if t.name == name)


def test_every_pinned_variable_is_found_in_the_repository():
    for t in pins.TOOLS:
        assert pins.current(t, ROOT), f"{t.name}: no pinned version found"
        for path, ps in t.files.items():
            if (ROOT / path).is_file():
                for p in ps:
                    assert pins._var_rx(p.var).search((ROOT / path).read_text()), f"{t.name}: {p.var} not in {path}"


def test_every_workflow_that_pins_a_tool_is_known_to_the_script():
    # a pin the script does not know stays behind when the others move (the uv of the pinned tools workflow did)
    known = {(path, p.var) for t in pins.TOOLS for path, ps in t.files.items() for p in ps}
    moved_by_hand = {"KUBECTL_VERSION", "KUBECTL_SHA256", "CALICO_VERSION", "CALICO_SHA256", "KUBEHOUND_VERSION",
                     "KUBEHOUND_SHA256", "GREMLINPYTHON_VERSION", "SHELLCHECK_VERSION", "SHELLCHECK_SHA256",
                     "KYVERNO_INSTALL_SHA256",     # install.yaml is not in Kyverno's checksums.txt
                     # the kyverno-legacy job stays on the last Kyverno that runs kyverno.io policies (#321)
                     "KYVERNO_LEGACY_VERSION", "KYVERNO_LEGACY_SHA256", "KYVERNO_LEGACY_INSTALL_SHA256",
                     "GATEKEEPER_VERSION", "GATEKEEPER_SHA256",     # a manifest of its repository, no checksum file
                     "NUCLEI_TEMPLATE_SHA256"}      # one template file at a commit of nuclei-templates (#323)
    for workflow in sorted((ROOT / ".github" / "workflows").glob("*.yml")):
        path = f".github/workflows/{workflow.name}"
        for var in re.findall(r'^  ([A-Z0-9_]+_(?:VERSION|SHA256)): "', workflow.read_text(), re.M):
            assert (path, var) in known or var in moved_by_hand, f"{path}: {var} is pinned and not in scripts/update_pins.py"
    assert (".github/workflows/pinned-tools.yml", "UV_VERSION") in known
    # every place that pins uv has the same version
    uv = {re.search(r'UV_VERSION: "([^"]+)"', (ROOT / path).read_text()).group(1) for path in tool("uv").files
          if "workflows" in path}
    assert len(uv) == 1, uv


def test_trivy_update_moves_every_pin_with_published_checksums(repo):
    sha = {"trivy_9.9.9_Linux-64bit.tar.gz": "a" * 64, "trivy_9.9.9_Linux-ARM64.tar.gz": "b" * 64}
    checksums = "\n".join(f"{v}  {k}" for k, v in sha.items()) + f"\n{'c' * 64}  trivy_9.9.9_macOS-64bit.tar.gz\n"
    updates = pins.plan([tool("trivy")], repo, now=NOW, latest_fn=lambda t: ("9.9.9", NOW - timedelta(days=5)),
                        checksum_fn=lambda t, v: checksums)
    assert updates[0]["to"] == "9.9.9" and updates[0]["shas"] == sha
    changed = pins.apply(updates, [tool("trivy")], repo)
    assert changed == [".github/workflows/image.yml", ".github/workflows/security-pipeline.yml", "deploy/Containerfile"]
    container = (repo / "deploy/Containerfile").read_text()
    assert "ARG TRIVY_VERSION=9.9.9" in container and f"ARG TRIVY_SHA256_ARM64={'b' * 64}" in container
    assert f'TRIVY_SHA256: "{"a" * 64}"' in (repo / ".github/workflows/image.yml").read_text()


def test_too_recent_and_denied_releases_are_held(repo):
    recent = pins.plan([tool("semgrep")], repo, now=NOW, latest_fn=lambda t: ("9.0.0", NOW - timedelta(days=1)))
    assert recent[0]["skipped"] == "released 1 day(s) ago" and pins.apply(recent, [tool("semgrep")], repo) == []
    denied = pins.plan([tool("trivy")], repo, now=NOW, latest_fn=lambda t: ("0.69.5", NOW - timedelta(days=30)))
    assert denied == [] or denied[0]["skipped"].startswith("denied")      # 0.69.5 is older than the pin anyway
    pins.DENY["semgrep"] = {"9.0.0"}
    try:
        held = pins.plan([tool("semgrep")], repo, now=NOW, latest_fn=lambda t: ("9.0.0", NOW - timedelta(days=30)))
        assert held[0]["skipped"] == "denied (known-bad release)"
    finally:
        del pins.DENY["semgrep"]


def test_a_tool_held_below_a_release_is_not_moved_and_says_why(repo, monkeypatch):
    # nothing is held as shipped: the Kyverno hold went away with the migration of the policies to ValidatingPolicy
    assert pins.HOLD == {}
    have, old = pins.current(tool("kyverno"), repo), NOW - timedelta(days=40)
    monkeypatch.setattr(pins, "HOLD", {"kyverno": ("9.0.0", "the policies are to be migrated first")})
    for release in ("9.0.0", "9.1.3"):
        got = pins.plan([tool("kyverno")], repo, now=NOW, latest_fn=lambda t, r=release: (r, old),
                        checksum_fn=lambda t, v: "", digest_fn=lambda image, v: "")
        assert len(got) == 1 and got[0]["to"] == release
        assert got[0]["skipped"] == "held below 9.0.0: the policies are to be migrated first"
    assert pins.current(tool("kyverno"), repo) == have                # nothing was written
    report = pins.markdown(pins.plan([tool("kyverno")], repo, now=NOW, latest_fn=lambda t: ("9.0.0", old),
                                     checksum_fn=lambda t, v: "", digest_fn=lambda image, v: ""))
    assert "Held back:" in report and "kyverno 9.0.0: held below 9.0.0" in report
    # a release below the hold is proposed as any other
    got = pins.plan([tool("kyverno")], repo, now=NOW, latest_fn=lambda t: ("8.9.9", old),
                    checksum_fn=lambda t, v: "0" * 64, digest_fn=lambda image, v: "")
    assert len(got) == 1 and got[0]["to"] == "8.9.9" and not got[0].get("skipped")


def test_no_update_when_current_and_source_errors_are_reported(repo):
    assert pins.plan([tool("ruff")], repo, now=NOW, latest_fn=lambda t: (pins.current(t, repo), NOW)) == []

    def down(t):
        raise ConnectionError("boom")
    assert pins.plan([tool("ruff")], repo, now=NOW, latest_fn=down)[0]["skipped"].startswith("source unreachable")


def test_uv_moves_in_workflows_and_the_action(repo):
    updates = pins.plan([tool("uv")], repo, now=NOW, latest_fn=lambda t: ("9.1.0", NOW - timedelta(days=10)),
                        digest_fn=lambda image, tag: "sha256:" + "0" * 64)
    changed = pins.apply(updates, [tool("uv")], repo)
    assert "action.yml" in changed and 'version: "9.1.0"' in (repo / "action.yml").read_text()
    assert 'UV_VERSION: "9.1.0"' in (repo / ".github/workflows/release.yml").read_text()


def test_missing_checksum_is_an_error(repo):
    with pytest.raises(ValueError, match="no SHA-256"):
        pins.plan([tool("kind")], repo, now=NOW, latest_fn=lambda t: ("9.9.9", NOW - timedelta(days=9)),
                  checksum_fn=lambda t, v: f"{'d' * 64}  kind-darwin-arm64\n")
    single = pins.sha_for("helm-v9.9.9-linux-amd64.tar.gz", f"{'e' * 64}  helm-v9.9.9-linux-amd64.tar.gz\n")
    assert single == "e" * 64


def test_markdown_report():
    text = pins.markdown([{"tool": "trivy", "from": "0.77.0", "to": "0.78.0", "age_days": 4, "shas": {}},
                          {"tool": "semgrep", "from": "1.1", "to": "1.2", "skipped": "released 1 day(s) ago"}])
    assert "1 update(s)" in text and "| trivy | 0.77.0 | 0.78.0 |" in text and "semgrep 1.2: released" in text


def test_uv_image_moves_with_the_uv_version(repo):
    digest = "sha256:" + "f" * 64
    updates = pins.plan([tool("uv")], repo, now=NOW, latest_fn=lambda t: ("9.1.0", NOW - timedelta(days=10)),
                        digest_fn=lambda image, tag: digest if (image, tag) == ("ghcr.io/astral-sh/uv", "9.1.0") else "")
    changed = pins.apply(updates, [tool("uv")], repo)
    assert "deploy/Containerfile" in changed
    assert f"FROM ghcr.io/astral-sh/uv:9.1.0@{digest} AS uv" in (repo / "deploy/Containerfile").read_text()


def test_image_digest_from_the_registry():
    class Resp:
        def __init__(self, data=None, headers=None):
            self.data, self.headers = data, headers or {}

        def json(self):
            return self.data

        def raise_for_status(self):
            pass

    class Session:
        def get(self, url, params=None, timeout=None):
            assert url == "https://ghcr.io/token" and params == {"scope": "repository:astral-sh/uv:pull"}
            return Resp({"token": "t"})

        def head(self, url, timeout=None, headers=None):
            assert url.endswith("/v2/astral-sh/uv/manifests/9.1.0") and headers["Authorization"] == "Bearer t"
            return Resp(headers={"Docker-Content-Digest": "sha256:" + "a" * 64})

    assert pins.image_digest("ghcr.io/astral-sh/uv", "9.1.0", Session()) == "sha256:" + "a" * 64


def test_dependabot_leaves_the_pins_of_other_updaters_alone():
    import yaml
    cfg = yaml.safe_load((ROOT / ".github/dependabot.yml").read_text())
    ignored = {i["dependency-name"] for u in cfg["updates"] for i in u.get("ignore", [])}
    assert {"ghcr.io/astral-sh/uv", "ubuntu"} <= ignored
    numpy = next(i for u in cfg["updates"] for i in u.get("ignore", []) if i["dependency-name"] == "numpy")
    assert "version-update:semver-patch" not in numpy["update-types"]       # only what Python 3.11 cannot have (#687)
    assert "tokenizers" not in ignored  # the guard handles tokenizers 0.x and 1.x (#113): majors are proposed again
