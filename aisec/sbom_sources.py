"""What runs, as packages: SBOMs of container images and dependency lockfiles, for the Research Agent.

- container images: Trivy writes a CycloneDX SBOM of the image (registry, local Podman / Docker engine, or an
  image archive), then scans that SBOM. OS packages (apk, deb, rpm) are covered by Trivy's advisories; OSV only
  answers for language packages, so both are used and duplicates are dropped.
- lockfiles: composer.lock and package-lock.json are read here; any other format Trivy knows (yarn.lock,
  pnpm-lock.yaml, go.sum, Cargo.lock, Gemfile.lock, poetry.lock, requirements.txt...) goes through `trivy fs`.

Trivy is an external binary: pin it and check its SHA-256 (the CI does it from env TRIVY_VERSION / TRIVY_SHA256).
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from urllib.parse import quote

_IMAGE_REF = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:@+-]{0,254}$")
_PLATFORM = re.compile(r"^[a-z0-9]+/[a-z0-9]+(/[a-z0-9]+)?$")


def find_trivy(explicit: str | None = None) -> str:
    trivy = explicit or shutil.which("trivy")
    if not trivy:
        raise FileNotFoundError("trivy not found: install a pinned release and check its SHA-256 (docs: section 17)")
    return trivy


def _run(cmd: list[str], timeout: int) -> None:
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0:
        raise RuntimeError(f"{Path(cmd[0]).name} {cmd[1]} failed ({proc.returncode}): {proc.stderr.strip()[-800:]}")


def image_sbom(ref: str, out: Path, trivy: str, platform: str | None = None, timeout: int = 1800) -> Path:
    """CycloneDX SBOM of an image: a registry reference (name:tag or name@sha256:...), a local image, or an
    archive (a path ending in .tar)."""
    if not ref.endswith(".tar") and not _IMAGE_REF.match(ref):
        raise ValueError(f"not an image reference: {ref!r}")
    cmd = [trivy, "image", "--quiet", "--format", "cyclonedx", "--output", str(out)]
    if platform:
        if not _PLATFORM.match(platform):
            raise ValueError(f"not a platform: {platform!r}")
        cmd += ["--platform", platform]
    cmd += ["--input", ref] if ref.endswith(".tar") else [ref]
    _run(cmd, timeout)
    return out


def path_sbom(path: str | Path, out: Path, trivy: str, timeout: int = 900) -> Path:
    """CycloneDX SBOM of a project folder or a lockfile (`trivy fs`)."""
    _run([trivy, "fs", "--quiet", "--format", "cyclonedx", "--output", str(out), str(path)], timeout)
    return out


def scan_sbom(sbom: Path, out: Path, trivy: str, timeout: int = 900) -> dict:
    """Trivy vulnerability report (JSON, the format aisec.ingest.trivy reads) for an SBOM."""
    _run([trivy, "sbom", "--quiet", "--format", "json", "--output", str(out), str(sbom)], timeout)
    return json.loads(out.read_text())


# ---------------------------------------------------------------- lockfiles read without any tool
def composer_purls(doc: dict) -> list[str]:
    out = []
    for pkg in (doc.get("packages") or []) + (doc.get("packages-dev") or []):
        name, version = pkg.get("name", ""), str(pkg.get("version", "")).removeprefix("v")
        if "/" in name and version and not version.startswith("dev-"):
            vendor, _, project = name.partition("/")
            out.append(f"pkg:composer/{quote(vendor)}/{quote(project)}@{version}")
    return sorted(set(out))


def npm_purls(doc: dict) -> list[str]:
    """package-lock.json v2 / v3 (`packages`) and v1 (`dependencies`)."""
    found: dict[str, str] = {}
    for path, meta in (doc.get("packages") or {}).items():
        if not path or meta.get("link") or not meta.get("version"):
            continue
        found[meta.get("name") or path.rsplit("node_modules/", 1)[-1]] = meta["version"]
    stack = list((doc.get("dependencies") or {}).items())
    while stack:
        name, meta = stack.pop()
        if meta.get("version") and not str(meta["version"]).startswith(("file:", "git", "http")):
            found.setdefault(name, meta["version"])
        stack.extend((meta.get("dependencies") or {}).items())
    out = []
    for name, version in found.items():
        scope, _, base = name.rpartition("/")
        out.append(f"pkg:npm/{quote(scope)}/{base}@{version}" if scope else f"pkg:npm/{name}@{version}")
    return sorted(set(out))


def lockfile_purls(path: str | Path) -> list[str] | None:
    """purls of a lockfile read natively, or None when the format needs `trivy fs`."""
    p = Path(path)
    if p.name == "composer.lock":
        return composer_purls(json.loads(p.read_text()))
    if p.name in ("package-lock.json", "npm-shrinkwrap.json"):
        return npm_purls(json.loads(p.read_text()))
    return None


def registry_ref(image: str, digest: str) -> str:
    """name@digest from a container's image (tag dropped) so the scan matches what really runs."""
    name = image.split("@", 1)[0]
    last = name.rsplit("/", 1)
    if ":" in last[-1]:
        name = name.rsplit(":", 1)[0]
    return f"{name}@{digest}" if digest.startswith("sha256:") else image
