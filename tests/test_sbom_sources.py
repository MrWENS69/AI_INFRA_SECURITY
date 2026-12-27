"""SBOM sources for the Research Agent: container images (Trivy), lockfiles (native, or trivy fs), the images of a
recon-host inventory. Fixtures: real Trivy 0.77.0 output for an alpine:3.20 image; OSV answers are recorded."""
import json
import os
import shutil
import stat
import sys
from pathlib import Path

import pytest

from aisec import collect
from aisec.collectors.images import sbom as sbom_sources
from aisec.collectors.images.research import intel_changes
from aisec.core.intel import ThreatIntel
from aisec.core.kb import KnowledgeBase
from aisec.orchestrator import Config

FIX = Path(__file__).resolve().parent / "fixtures"


def test_lockfiles_read_natively():
    assert sbom_sources.lockfile_purls(FIX / "sbom/composer.lock") == [
        "pkg:composer/guzzlehttp/guzzle@7.4.4", "pkg:composer/phpunit/phpunit@9.6.0",
        "pkg:composer/symfony/http-kernel@5.4.20"]  # dev-main branches have no version OSV can match
    assert sbom_sources.lockfile_purls(FIX / "sbom/package-lock.json") == [
        "pkg:npm/%40babel/core@7.20.0", "pkg:npm/lodash@4.17.15"]  # linked local packages skipped
    assert sbom_sources.lockfile_purls(FIX / "sbom/yarn.lock") is None  # -> trivy fs


def test_registry_reference_pins_the_running_digest():
    assert sbom_sources.registry_ref("docker.io/library/alpine:latest", "sha256:ab") == "docker.io/library/alpine@sha256:ab"
    assert sbom_sources.registry_ref("registry.example.com:5000/app:1.2", "sha256:cd") == \
        "registry.example.com:5000/app@sha256:cd"
    assert sbom_sources.registry_ref("localhost/app:dev", "") == "localhost/app:dev"
    with pytest.raises(ValueError):
        sbom_sources.image_sbom("alpine; rm -rf /", Path("x"), "trivy")


@pytest.fixture
def fake_trivy(tmp_path):
    """A trivy stand-in that answers with the recorded outputs and logs its arguments."""
    log = tmp_path / "trivy.log"
    script = tmp_path / "trivy"
    script.write_text(f"""#!{sys.executable}
import json, shutil, sys
args = sys.argv[1:]
open({str(log)!r}, "a").write(json.dumps(args) + "\\n")
out = args[args.index("--output") + 1]
src = {{"image": {str(FIX / "sbom/alpine-image.cdx.json")!r}, "sbom": {str(FIX / "sbom/alpine-image.trivy.json")!r},
        "fs": {str(FIX / "osv/sbom.cdx.json")!r}}}[args[0]]
shutil.copy(src, out)
""")
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    return script, log


@pytest.fixture
def fake_osv(monkeypatch):
    from test_research import FakeOsv

    monkeypatch.setattr("aisec.collectors.images.research.requests.Session", FakeOsv)


def _cfg(tmp_path, collectors):
    return Config(kb_path=str(tmp_path / "kb.db"), out_dir=str(tmp_path / "out"), inbox=str(tmp_path / "in"),
                  intel_dir=str(tmp_path / "intel"), collect=collectors)


@pytest.mark.posix("its fake program is a shell script")
def test_image_and_lockfile_sources(tmp_path, fake_trivy, fake_osv):
    trivy, log = fake_trivy
    cfg = _cfg(tmp_path, [{"kind": "sbom", "name": "runtime", "trivy": str(trivy), "platform": "linux/arm64",
                           "image": "registry.example.com/shop/web:1.4",
                           "lockfile": [str(FIX / "sbom/package-lock.json"), str(FIX / "sbom/yarn.lock")],
                           "cache": str(tmp_path / "osv")}])
    out = collect.run_collectors(cfg, KnowledgeBase(cfg.kb_path))[0]
    findings = json.loads(out.read_text())["findings"]
    image = [f for f in findings if f["source"] == "trivy"]
    assert {f["rule_id"] for f in image} == {"CVE-2026-107891"} and len(image) == 2  # musl, musl-utils
    assert all("registry.example.com/shop/web:1.4" in f["location"] and "running-image" in f["tags"] for f in image)
    assert any(f["source"] == "osv" and f["resource"] == "lodash@4.17.15" for f in findings)
    calls = [json.loads(line) for line in log.read_text().splitlines()]
    assert [c[0] for c in calls] == ["fs", "image", "sbom"]
    assert "--platform" in calls[1] and "linux/arm64" in calls[1]


@pytest.mark.posix("its fake program is a shell script")
def test_images_from_a_recon_host_inventory(tmp_path, fake_trivy, fake_osv):
    from test_recon_host import FixtureRunner

    from aisec.collectors.host.linux import HostRecon

    trivy, log = fake_trivy
    inv = tmp_path / "host.json"
    inv.write_text(json.dumps(HostRecon(FixtureRunner("podman"), "lab").collect()))
    cfg = _cfg(tmp_path, [{"kind": "sbom", "name": "images", "trivy": str(trivy), "images_from": "lab",
                           "cache": str(tmp_path / "osv")}])
    kb = KnowledgeBase(cfg.kb_path)
    kb.log(None, "collector", "lab:done", {"output": str(inv)})
    findings = json.loads(collect.run_collectors(cfg, kb)[0].read_text())["findings"]
    refs = [json.loads(line)[-1] for line in log.read_text().splitlines() if json.loads(line)[0] == "image"]
    assert refs == ["docker.io/library/alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc"]
    assert any(f["location"].startswith("containers shop-web, shop-admin, shop-db") for f in findings)

    # a CVE of a running image entering CISA KEV raises the existing intel alert
    from aisec.core.models import Finding

    running = [Finding.from_dict(f) for f in findings]
    events = intel_changes(ThreatIntel(kev=set(), epss={}), ThreatIntel(kev={"CVE-2026-107891"}, epss={}), running)
    assert [(e["cve"], e["change"]) for e in events] == [("CVE-2026-107891", "kev")]


@pytest.mark.skipif(not (shutil.which("trivy") and os.getenv("AISEC_RUN_TRIVY")),
                    reason="set AISEC_RUN_TRIVY=1 with a pinned trivy in PATH (downloads its vulnerability DB)")
def test_real_trivy_on_an_image_archive(tmp_path):
    archive = os.getenv("AISEC_TRIVY_ARCHIVE")
    if not archive:
        pytest.skip("set AISEC_TRIVY_ARCHIVE to an image archive (podman save -o image.tar <image>)")
    trivy = sbom_sources.find_trivy()
    sbom = sbom_sources.image_sbom(archive, tmp_path / "image.cdx.json", trivy)
    report = sbom_sources.scan_sbom(sbom, tmp_path / "image.trivy.json", trivy)
    assert json.loads(sbom.read_text())["bomFormat"] == "CycloneDX" and "Results" in report
