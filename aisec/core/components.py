"""The optional parts of aisec: what each one is for, and how to get it (#590).

One table, read by the command line (a part that is not there is a sentence and exit code 2, not a traceback), by
the scheduled collectors, by ``aisec doctor`` and by the tests of ``deploy/Containerfile``, whose build arguments
are named here. A package that is missing and is not in this table is a defect of the installation: it is left to
fail as it does.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Component:
    name: str               # the Python package or the program
    kind: str               # "package" or "program"
    what: str               # what needs it, in a few words
    extra: str = ""         # the extra of the Python package that brings it
    build_arg: str = ""     # the argument of deploy/Containerfile that builds it into the image
    default: bool = False   # built into the image when the argument is not given


COMPONENTS = {c.name: c for c in (
    Component("boto3", "package", "the AWS inventory and its attack paths (aisec recon aws, the recon-aws collector)",
              extra="aws", build_arg="WITH_AWS", default=True),
    Component("anthropic", "package", "explanations and fixes written by Claude (AISEC_LLM=anthropic)",
              extra="anthropic", build_arg="WITH_ANTHROPIC", default=True),
    Component("mcp", "package", "the lab MCP server and the live tests of the MCP gateway",
              extra="mcp", build_arg="WITH_MCP"),
    Component("onnxruntime", "package", "the classifier guard for prompts (--guard classifier)", extra="guard"),
    Component("pypdf", "package", "PDF files in aisec scan docs and the scan-docs collector (without it they are "
              "said as not read)", extra="docs", build_arg="WITH_DOCS", default=True),
    Component("trivy", "program", "vulnerabilities of images, lockfiles and IaC (aisec scan image, the sbom collector)",
              build_arg="WITH_TRIVY", default=True),
    Component("nuclei", "program", "nuclei templates on your sites (aisec scan nuclei, the scan-nuclei collector)",
              build_arg="WITH_NUCLEI", default=True),
    Component("trufflehog", "program", "secrets in files and history (aisec scan secrets, the scan-secrets collector)",
              build_arg="WITH_TRUFFLEHOG"),
    Component("kubescape", "program", "Kubernetes posture (aisec scan kubescape, the scan-kubescape collector)",
              build_arg="WITH_KUBESCAPE"),
    Component("tesseract", "program", "the text images show (aisec scan docs --ocr, the scan-docs collector with "
              "ocr: true)", build_arg="WITH_TESSERACT"),
)}
# a package that comes with another one, by the name an import fails on
ALIASES = {"botocore": "boto3", "tokenizers": "onnxruntime"}
# the package a scheduled collector cannot run without, by kind
COLLECTOR_PACKAGES = {"recon-aws": "boto3"}


def in_container() -> bool:
    """aisec runs in a container of Podman or Docker, or in a pod: what it reads around it is not the host."""
    return (Path("/run/.containerenv").exists() or Path("/.dockerenv").exists()
            or bool(os.environ.get("KUBERNETES_SERVICE_HOST")))


def get(name: str | None) -> Component | None:
    root = (name or "").split(".")[0]
    return COMPONENTS.get(ALIASES.get(root, root))


def how_to_get(component: Component) -> str:
    """Where the part comes from: the extra of the package, and the build argument of the server image."""
    ways = []
    if component.extra:
        ways.append(f"`uv sync --extra {component.extra}` in a checkout, or `uv tool install "
                    f"'ai-infra-sec[{component.extra}]'`")
    if component.build_arg:
        ways.append(f"in the server image, `--build-arg {component.build_arg}=1` "
                    + ("(it is built in unless the image was built with 0)" if component.default else
                       "(it is not built in by default)"))
    return "; ".join(ways) or "see docs/GETTING-STARTED.md"


def missing(name: str | None) -> str | None:
    """The sentence for an optional part that is not there, or None when the name is not one of them."""
    component = get(name)
    if component is None:
        return None
    here = "installed" if component.kind == "package" else "on the PATH"
    return (f"{component.name} is not {here}, and this needs it: {component.what}. "
            f"To get it: {how_to_get(component)}.")
