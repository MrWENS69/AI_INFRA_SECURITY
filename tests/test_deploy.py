"""Server deployment files (deploy/): pinned images and tools, hardened runtime, no secret values."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEPLOY = ROOT / "deploy"


def test_containerfile_pins_everything():
    text = (DEPLOY / "Containerfile").read_text()
    froms = re.findall(r"^FROM\s+(\S+)", text, re.M)
    assert froms and all("@sha256:" in f for f in froms)  # base images by digest
    assert re.search(r"TRIVY_SHA256_AMD64=[0-9a-f]{64}", text) and re.search(r"TRIVY_SHA256_ARM64=[0-9a-f]{64}", text)
    assert "sha256sum -c" in text and "uv sync --locked" in text
    assert re.search(r"^USER 10001$", text, re.M)  # not root at runtime
    from aisec.collectors.web import nuclei as scan_nuclei

    assert f"ARG NUCLEI_VERSION={scan_nuclei.NUCLEI_VERSION}" in text
    assert scan_nuclei.NUCLEI_SHA256["linux_amd64"] in text and scan_nuclei.NUCLEI_SHA256["linux_arm64"] in text
    ci = (ROOT / ".github/workflows/security-pipeline.yml").read_text()
    version = re.search(r'TRIVY_VERSION: "([\d.]+)"', ci).group(1)
    assert f"ARG TRIVY_VERSION={version}" in text and re.search(r'TRIVY_SHA256: "([0-9a-f]{64})"', ci).group(1) in text
    uv = re.search(r'UV_VERSION: "([\d.]+)"', ci).group(1)
    assert f"ghcr.io/astral-sh/uv:{uv}@" in text  # the image's uv is the CI's uv


def test_runtime_is_hardened_and_secrets_stay_out():
    quadlet = (DEPLOY / "aisec.container").read_text()
    for line in ("ReadOnly=true", "DropCapability=ALL", "NoNewPrivileges=true", ":/config:ro", ":/ssh:ro"):
        assert line in quadlet
    service = (DEPLOY / "aisec-cycle.service").read_text()
    for flag in ("--read-only", "--cap-drop ALL", "no-new-privileges", ":/config:ro"):
        assert flag in service
    env = (DEPLOY / "aisec.env.example").read_text()
    values = [line.split("=", 1)[1] for line in env.splitlines() if "=" in line and not line.startswith("#")]
    assert all(v in ("", "none") for v in values)  # names only
    config = (DEPLOY / "aisec.yaml.example").read_text()
    assert "authorized: true" in config and "<host>" in config and "/data/aisec.db" in config
