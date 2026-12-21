"""`aisec sast`: scan a project that lives elsewhere (another repository, a server checkout) in place with the
repository's Semgrep profiles, and write the Semgrep JSON that `aisec run -i` ingests. Nothing is copied here.

Profiles are rule files in `.semgrep/` of this checkout: `php` (PHP web applications: SQL built by string
operations, XSS, file inclusion, command execution, unserialize, weak session cookies, POST handlers without a
CSRF check, hardcoded credentials) and `llm` (LLM application code: model output reaching eval, a shell, SQL or
HTML; agents given a shell or a Python REPL; frameworks' safety switches turned off; request data in the system
prompt; calls without an output limit). Semgrep runs through uvx at the version the CI pins.
"""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

from aisec.collectors.base import Context, as_list, register

ROOT = Path(__file__).resolve().parents[3]
SEMGREP_VERSION = "1.190.0"  # keep in step with SEMGREP_VERSION in .github/workflows/security-pipeline.yml
PROFILES = {"php": ROOT / ".semgrep" / "php-rules.yml", "llm": ROOT / ".semgrep" / "llm-rules.yml",
            "mcp": ROOT / ".semgrep" / "mcp-rules.yml"}


def semgrep_command(path: str | Path, out: str | Path, profile: str, registry: list[str] | None = None) -> list[str]:
    if profile not in PROFILES:
        raise ValueError(f"unknown profile {profile!r} (known: {', '.join(PROFILES)})")
    cmd = ["uvx", f"semgrep@{SEMGREP_VERSION}", "scan", "--metrics", "off", "--json", "--output", str(out),
           "--config", str(PROFILES[profile])]
    for config in registry or []:  # e.g. p/php, p/owasp-top-ten (downloaded from the Semgrep registry)
        if not config.startswith(("p/", "r/")):
            raise ValueError(f"registry configs look like p/<name>: {config!r}")
        cmd += ["--config", config]
    return cmd + [str(Path(path).resolve())]


def scan(path: str | Path, out: str | Path, profile: str = "php", registry: list[str] | None = None,
         timeout: int = 1800) -> dict:
    if not Path(path).is_dir():
        raise FileNotFoundError(f"{path} is not a folder")
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(semgrep_command(path, out, profile, registry), capture_output=True, text=True,
                          timeout=timeout)
    if proc.returncode not in (0, 1):  # 1 = findings with --error, not a failure
        raise RuntimeError(f"semgrep failed ({proc.returncode}): {proc.stderr.strip()[-800:]}")
    return json.loads(Path(out).read_text())


@register("sast", keys={"path", "profile", "registry"})
def scheduled(spec: dict, ctx: Context) -> Path:
    """``sast``: a Semgrep profile on a project folder, scanned in place."""
    scan(spec["path"], ctx.out, profile=spec.get("profile", "php"), registry=as_list(spec.get("registry")))
    return ctx.out
