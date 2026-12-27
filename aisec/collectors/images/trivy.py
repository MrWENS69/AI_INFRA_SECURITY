"""Container images and infrastructure as code with Trivy (``aisec scan image`` / ``aisec scan iac``, collector kinds
``scan-image`` and ``scan-iac``).

- images: vulnerabilities of the OS packages and language dependencies, secrets and misconfigurations baked into
  the image (``trivy image``); the image is pulled from its registry, nothing runs
- infrastructure as code: Dockerfiles, Kubernetes manifests, Helm charts, Terraform, CloudFormation
  (``trivy config``), read in place

Trivy's JSON goes through ``aisec.ingest.trivy``, then triage adds what Trivy does not know: CISA KEV, EPSS, public
exploits, whether a running workload uses the image (attack paths). Trivy is not a Python package: the server image
(deploy/Containerfile) ships it, pinned and checksum-verified; elsewhere put the same version on the PATH.
Versions 0.69.4 to 0.69.6 are refused (CVE-2026-33634, compromised releases).
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

from aisec.collectors.base import Context, as_list, register
from aisec.core import components
from aisec.core.models import findings_document
from aisec.ingest import trivy as trivy_parser

TRIVY_VERSION = "0.77.0"  # the version the CI and deploy/Containerfile pin (scripts/update_pins.py moves it)
BAD_VERSIONS = {"0.69.4", "0.69.5", "0.69.6"}


def binary() -> str:
    path = shutil.which("trivy")
    if not path:
        raise RuntimeError(f"{components.missing('trivy')} Outside the image: Trivy {TRIVY_VERSION} from its GitHub "
                           "release, with its SHA-256 checked (docs/GETTING-STARTED.md)")
    out = subprocess.run([path, "--version"], capture_output=True, encoding="utf-8", errors="replace", timeout=60).stdout
    m = re.search(r"Version:\s*v?([\d.]+)", out)
    if m and m.group(1) in BAD_VERSIONS:
        raise RuntimeError(f"trivy {m.group(1)} is a compromised release (CVE-2026-33634): install {TRIVY_VERSION}")
    return path


def image_command(trivy: str, ref: str, out: str | Path) -> list[str]:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/:@+-]{0,511}", ref):
        raise ValueError(f"not an image reference: {ref!r}")
    return [trivy, "image", "--quiet", "--format", "json", "--scanners", "vuln,secret,misconfig", "--output",
            str(out), "--", ref]


def config_command(trivy: str, path: str | Path, out: str | Path) -> list[str]:
    return [trivy, "config", "--quiet", "--format", "json", "--output", str(out), "--", str(Path(path))]


def _run(cmd: list[str], out: Path, timeout: int) -> dict:
    out.parent.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(cmd, capture_output=True, encoding="utf-8", errors="replace", timeout=timeout)
    if proc.returncode != 0 or not out.is_file():
        raise RuntimeError(f"trivy failed ({proc.returncode}): {proc.stderr.strip()[-600:]}")
    return json.loads(out.read_text(encoding="utf-8"))


def scan_image(ref: str, out: str | Path, timeout: int = 1200) -> dict:
    return _run(image_command(binary(), ref, out), Path(out), timeout)


def scan_iac(path: str | Path, out: str | Path, timeout: int = 600) -> dict:
    if not Path(path).exists():
        raise FileNotFoundError(f"{path} does not exist")
    return _run(config_command(binary(), path, out), Path(out), timeout)


@register("scan-image", keys={"images"})
def scheduled_image(spec: dict, ctx: Context) -> Path:
    """``scan-image``: Trivy on each image of ``images`` (vulnerabilities, secrets, misconfigurations)."""
    findings = []
    for n, ref in enumerate(as_list(spec.get("images"))):
        findings += trivy_parser.parse(scan_image(ref, ctx.out.parent / f"{ctx.name}-{n}.trivy.json"))
    ctx.out.write_text(json.dumps(findings_document(findings), default=str), encoding="utf-8")
    return ctx.out


@register("scan-iac", keys={"paths"})
def scheduled_iac(spec: dict, ctx: Context) -> Path:
    """``scan-iac``: Trivy's misconfiguration checks on each folder of ``paths`` (Dockerfiles, Kubernetes, Helm,
    Terraform, CloudFormation)."""
    findings = []
    for n, path in enumerate(as_list(spec.get("paths"))):
        findings += trivy_parser.parse(scan_iac(path, ctx.out.parent / f"{ctx.name}-{n}.trivy.json"))
    ctx.out.write_text(json.dumps(findings_document(findings), default=str), encoding="utf-8")
    return ctx.out
