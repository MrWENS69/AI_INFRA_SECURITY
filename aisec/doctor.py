"""`aisec doctor`: what works on this machine, and the exact command to enable what does not.

Read-only checks: that every module of aisec loads, tools on PATH, optional Python extras, local services (Ollama,
moto), configuration files and which credentials are present. Secret values are never printed (only whether a
variable is set).
"""
from __future__ import annotations

import importlib
import importlib.util
import os
import pkgutil
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

import requests

from aisec import settings
from aisec.core import components, net


@dataclass
class Check:
    area: str
    name: str
    ok: bool
    detail: str = ""
    fix: str = ""
    required: bool = False      # this configuration needs it: a collector it schedules fails without it


# Modules that are not part of what a command loads: a lab server started with an optional extra, and the entry
# point of `python -m aisec`, which runs the command line when it is imported.
NOT_LOADED_BY_A_COMMAND = {"aisec.redteam.lab.vuln_mcp_server": "the lab MCP server, started with the mcp extra",
                           "aisec.__main__": "runs the command line"}


def modules_that_do_not_load() -> tuple[int, list[tuple[str, str]]]:
    """(how many modules of aisec were loaded, [(module, error)] for each one that could not be).

    An installed aisec has its run-time dependencies and nothing else. A module that imports another package when
    it is loaded breaks every command that uses it, and only there: `research versions` ended in a traceback on
    every installed aisec because one module imported a package the development environment alone had (#460), and
    the commands the release ran on the installed wheel (`--version`, `--help`, `doctor`) did not load it."""
    import aisec

    loaded, broken = 0, []
    for info in pkgutil.walk_packages(aisec.__path__, "aisec."):
        if info.name in NOT_LOADED_BY_A_COMMAND:
            continue
        try:
            importlib.import_module(info.name)
            loaded += 1
        except Exception as exc:  # noqa: BLE001 - whatever stops a module from loading is what is reported
            broken.append((info.name, f"{type(exc).__name__}: {exc}"))
    return loaded, broken


def _modules() -> Check:
    loaded, broken = modules_that_do_not_load()
    if not broken:
        return Check("core", "aisec modules", True, f"all {loaded} load")
    shown = "; ".join(f"{name} ({error})" for name, error in broken[:5]) + ("; ..." if len(broken) > 5 else "")
    return Check("core", "aisec modules", False, f"{len(broken)} do not load: {shown}",
                 "this installation lacks a package aisec needs: reinstall it with its dependencies (uv sync, or the "
                 "package of your system), and report it if it stays", required=True)


def _tool(name: str, fix: str, area: str, version_args: tuple[str, ...] = ("--version",)) -> Check:
    path = shutil.which(name)
    if not path:
        return Check(area, name, False, "not on PATH", fix)
    try:
        out = subprocess.run([path, *version_args], capture_output=True, encoding="utf-8", errors="replace", timeout=30)
        lines = (out.stdout or out.stderr or "").strip().splitlines()
        # the first line with a digit: ShellCheck starts with a banner, Kubescape with a sentence
        version = next((ln.strip() for ln in lines if any(ch.isdigit() for ch in ln)), lines[0] if lines else "")[:60]
    except (OSError, subprocess.SubprocessError):
        version = ""
    return Check(area, name, True, version or path)


def _extra(module: str, extra: str, area: str, what: str) -> Check:
    ok = importlib.util.find_spec(module) is not None
    part = components.get(module)
    return Check(area, f"{module} ({what})", ok, "installed" if ok else "missing",
                 "" if ok else components.how_to_get(part) if part else f"uv sync --extra {extra}")


def _http(url: str, timeout: float = 3) -> bool:
    try:
        return net.get(url, timeout=timeout).status_code < 500
    except requests.RequestException:
        return False


# The program a scheduled collector runs, by kind, for the kinds that cannot work without one. `sbom` needs Trivy
# for some of its sources only (an image, some lockfiles): it is left out rather than guessed.
COLLECTOR_TOOLS = {"scan-nuclei": "nuclei", "scan-secrets": "trufflehog", "scan-kubescape": "kubescape",
                   "sast": "uvx", "recon-host": "ssh"}


def collector_needs(config_path: str | Path) -> list[tuple[str, str, str]]:
    """(collector name, kind, program) for the collectors a configuration schedules that need a program, the
    fragments of config.d/ included. A configuration that is missing or not valid gives none: it has its own check."""
    return [(name, spec["kind"], COLLECTOR_TOOLS[spec["kind"]])
            for name, spec, _ in _scheduled(config_path)
            if spec["kind"] in COLLECTOR_TOOLS and not (spec["kind"] == "recon-host" and spec.get("target") == "local")]


def _scheduled(config_path: str | Path) -> list[tuple[str, dict, str]]:
    try:
        return settings.load(config_path).collectors() if Path(config_path).is_file() else []
    except settings.ConfigError:
        return []


def collector_packages(config_path: str | Path) -> list[tuple[str, str, str]]:
    """(collector name, kind, Python package) for the collectors a configuration schedules that need an optional
    package (#590): in an image built without it, such a collector fails at every cycle."""
    return [(name, spec["kind"], components.COLLECTOR_PACKAGES[spec["kind"]])
            for name, spec, _ in _scheduled(config_path) if spec["kind"] in components.COLLECTOR_PACKAGES]


def run_checks(config_path: str = "config/aisec.yaml", env: dict | None = None) -> list[Check]:
    env = dict(os.environ) if env is None else env
    checks = [
        _modules(),
        _tool("uv", "curl -LsSf https://astral.sh/uv/install.sh | sh", "core"),
        _tool("custodian", "uv tool install c7n --with c7n-azure --with c7n-gcp --prerelease allow", "cloud fixes",
              ("version",)),
        _tool("kyverno", "see docs/GETTING-STARTED.md (Kyverno CLI binary, checksum verified)", "kubernetes",
              ("version",)),
        _tool("trivy", "see docs/GETTING-STARTED.md (pinned Trivy binary, checksum verified)", "scanners"),
        _tool("garak", "uv tool install garak --index https://download.pytorch.org/whl/cpu", "llm red team"),
        _tool("promptfoo", "npm install -g promptfoo@<pinned version>", "llm red team"),
        _extra("boto3", "aws", "cloud recon", "aisec recon aws, collectors"),
        _extra("onnxruntime", "guard", "llm guard", "classifier / combined / layered guards"),
        _extra("anthropic", "anthropic", "agents", "Claude explanations (AISEC_LLM=anthropic)"),
        _extra("mcp", "mcp", "ai agents", "poisoned lab MCP server, gateway live tests"),
        _extra("pypdf", "docs", "ai agents", "PDF files in aisec scan docs"),
        _tool("uvx", "comes with uv", "scanners"),
        _tool("nuclei", "see docs/GETTING-STARTED.md section 22 (pinned nuclei binary, checksum verified)", "scanners",
              ("-version",)),
        _tool("npx", "install Node.js (MCP inspector, promptfoo, npm-based MCP servers)", "ai agents"),
        _tool("trufflehog", "GitHub release trufflehog_<version>_linux_amd64.tar.gz, checked with `sha256sum -c "
              "--ignore-missing trufflehog_<version>_checksums.txt` (docs/GETTING-STARTED.md, TruffleHog)", "scanners"),
        _tool("kubescape", "GitHub release kubescape_<version>_linux_amd64, checked with `sha256sum -c "
              "--ignore-missing checksums.sha256` (docs/GETTING-STARTED.md, Kubescape)", "kubernetes", ("version",)),
        _tool("tesseract", "the package of your system (tesseract-ocr), or --build-arg WITH_TESSERACT=1 in the "
              "server image: the text images show, for aisec scan docs --ocr", "ai agents"),
        _tool("shellcheck", "GitHub release shellcheck-v<version>.linux.x86_64.tar.xz at the version and SHA-256 "
              "pinned in .github/workflows/security-pipeline.yml (SHELLCHECK_VERSION, SHELLCHECK_SHA256)", "scanners"),
    ]
    from aisec.collectors.sast.semgrep import PROFILES

    uvx = bool(shutil.which("uvx"))
    checks.append(Check("scanners", "Semgrep profiles", uvx,
                        f"{', '.join(sorted(PROFILES))}, run through uvx at the pinned version" if uvx else "uvx missing",
                        "install uv (uvx runs semgrep without installing it)"))
    checks.append(Check("scanners", "sigma-cli (Sigma rules check)", uvx,
                        "run through uvx at the pinned version" if uvx else "uvx missing",
                        'uvx --from "sigma-cli==<SIGMA_CLI_VERSION of .github/workflows/security-pipeline.yml>" '
                        "sigma check detections/sigma"))
    from aisec.ai.guard import MODEL_REPO, MODEL_REVISION

    model = Path(env.get("AISEC_MODELS_DIR") or "data/models") / MODEL_REPO.replace("/", "__") / MODEL_REVISION
    checks.append(Check("llm guard", "classifier model (ONNX)", model.is_dir(),
                        "downloaded" if model.is_dir() else "not downloaded yet",
                        "uv sync --extra guard, then any `--guard classifier` run downloads it (pinned, hash-checked)"))
    engine = shutil.which("podman") or shutil.which("docker")
    checks.append(Check("labs", "container engine (host lab, image)", bool(engine), engine or "none",
                        "install Podman (rootless) or Docker"))
    ollama = (env.get("OLLAMA_HOST") or "http://127.0.0.1:11434").rstrip("/")
    ollama = ollama if ollama.startswith("http") else f"http://{ollama}"
    checks.append(Check("llm lab", "Ollama", _http(f"{ollama}/api/tags"), ollama,
                        "install Ollama, then `ollama serve` and `ollama pull qwen2.5:1.5b`"))
    moto = env.get("AISEC_MOTO_ENDPOINT")
    checks.append(Check("cloud lab", "moto (mock AWS)", bool(moto) and _http(f"{moto}/moto-api/"), moto or "not set",
                        'MOTO_IAM_LOAD_MANAGED_POLICIES=true uvx --from "moto[server]" moto_server -p 15000 & '
                        "export AISEC_MOTO_ENDPOINT=http://127.0.0.1:15000"))
    cfg = Path(config_path)
    checks.append(Check("config", str(cfg), cfg.exists(), "found" if cfg.exists() else "missing",
                        f"cp config/aisec.example.yaml {cfg}"))
    if cfg.is_file():      # with the fragments of config.d/: what `aisec watch` would refuse to start on
        try:
            loaded = settings.load(cfg)
            checks.append(Check("config", "configuration", True, f"valid: {len(loaded.files)} file(s), "
                                f"{len(loaded.collectors())} collector(s)"))
        except settings.ConfigError as exc:
            checks.append(Check("config", "configuration", False, f"not valid: {exc}",
                                f"fix it, then `aisec config check -c {cfg}`", required=True))
    kev = Path("data/intel/kev.json")
    age = (time.time() - kev.stat().st_mtime) / 86400 if kev.exists() else None
    checks.append(Check("threat intel", "CISA KEV cache", age is not None and age < 7,
                        f"{age:.0f} day(s) old" if age is not None else "never downloaded", "uv run aisec intel update"))
    aws = any(env.get(k) for k in ("AWS_ACCESS_KEY_ID", "AWS_PROFILE", "AWS_WEB_IDENTITY_TOKEN_FILE")) or \
        Path(env.get("HOME", "~"), ".aws").exists()
    checks.append(Check("cloud recon", "AWS credentials", aws, "present (values not shown)" if aws else "none found",
                        "a read-only role (SecurityAudit) via profile, SSO or OIDC"))
    slack = sorted(k for k in env if k.startswith("SLACK_WEBHOOK_") and env[k])
    checks.append(Check("alerts", "Slack webhooks", bool(slack), ", ".join(slack) or "none set",
                        "export SLACK_WEBHOOK_URL=... (CI: repository secret)"))
    # what this configuration schedules: a collector whose program is missing fails at every cycle (#343)
    for name, kind, tool in collector_needs(cfg):
        found = shutil.which(tool)
        checks.append(Check("collectors", f"{tool} for collector {name} ({kind})", bool(found),
                            found or "not on PATH: this collector fails at every cycle, and what it covers is not tested",
                            "" if found else "install it (the tools above say how), or remove the collector from the "
                            "configuration", required=True))
    for name, kind, package in collector_packages(cfg):
        there = importlib.util.find_spec(package) is not None
        checks.append(Check("collectors", f"{package} for collector {name} ({kind})", there,
                            "installed" if there else
                            "not installed: this collector fails at every cycle, and what it covers is not tested",
                            "" if there else f"{components.how_to_get(components.COMPONENTS[package])}, or remove the "
                            "collector from the configuration", required=True))
    return checks


def render(checks: list[Check]) -> str:
    lines = []
    for c in checks:
        mark = "ok " if c.ok else "!! " if c.required else "-- "
        lines.append(f"  {mark} {c.area:<13} {c.name:<48} {c.detail}")
        if not c.ok and c.fix:
            lines.append(f"      {'':<13} enable: {c.fix}")
    ready = sum(c.ok for c in checks)
    lines.append(f"{ready}/{len(checks)} ready. Everything marked -- is optional: aisec runs without it.")
    missing = missing_required(checks)
    if missing:
        lines.append(f"{len(missing)} item(s) marked !! are needed here and missing.")
    return "\n".join(lines)


def missing_required(checks: list[Check]) -> list[Check]:
    return [c for c in checks if c.required and not c.ok]
