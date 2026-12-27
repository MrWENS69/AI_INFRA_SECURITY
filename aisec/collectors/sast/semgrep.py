"""`aisec sast`: scan a project that lives elsewhere (another repository, a server checkout) in place with the
repository's Semgrep profiles, and write the Semgrep JSON that `aisec run -i` ingests. Nothing is copied here.

Profiles are rule files in `.semgrep/` of this checkout: `php` (PHP web applications: SQL built by string
operations, XSS, file inclusion, command execution, unserialize, weak session cookies, POST handlers without a
CSRF check, hardcoded credentials), `llm` (LLM application code: model output reaching eval, a shell, SQL or
HTML; agents given a shell or a Python REPL; frameworks' safety switches turned off; request data in the system
prompt; calls without an output limit), `mcp` (MCP server code), `js` (Node.js / TypeScript), `go` and `java`
(commands and SQL built from strings, TLS verification off, request data in eval / paths / HTML, unsafe
deserialization and XML parsers, weak randomness for secrets) and `shell` (curl | sh, eval of variables, rm -rf on
an unguarded variable, chmod 777, TLS off, passwords on the command line). `auto` picks the profiles from the
project's files.
Semgrep runs through uvx at the version the CI pins.
"""
from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

from aisec.collectors.base import Context, as_list, register

ROOT = Path(__file__).resolve().parents[3]
SEMGREP_VERSION = "1.190.0"  # keep in step with SEMGREP_VERSION in .github/workflows/security-pipeline.yml
PROFILES = {name: ROOT / ".semgrep" / f"{name}-rules.yml"
            for name in ("php", "llm", "mcp", "js", "go", "java", "shell", "terraform", "docker")}
EXTENSIONS = {"php": (".php",), "js": (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx"), "go": (".go",),
              "java": (".java",), "shell": (".sh", ".bash"), "terraform": (".tf",)}
SKIP_DIRS = {".git", "node_modules", "vendor", ".venv", "venv", "site-packages", "__pycache__", "dist", "build",
             "target"}
_LLM_SDK = re.compile(r"\b(openai|anthropic|langchain|langgraph|litellm|ollama|llama_index|crewai|autogen)\b")
_MCP_SDK = re.compile(r"@modelcontextprotocol/sdk|\bfrom mcp\b|\bimport mcp\b|FastMCP|McpServer")


def auto_profiles(path: str | Path, max_files: int = 5000) -> list[str]:
    """The profiles a project needs: from its file extensions, plus ``llm`` / ``mcp`` when its Python or JavaScript
    code imports an LLM SDK or the MCP SDK (dependencies and build output are skipped)."""
    root, found, seen = Path(path), set(), 0
    for f in root.rglob("*"):
        if not f.is_file() or SKIP_DIRS & set(f.relative_to(root).parts):
            continue
        seen += 1
        if seen > max_files:
            break
        found |= {name for name, exts in EXTENSIONS.items() if f.suffix in exts}
        if f.name.lower().startswith(("dockerfile", "containerfile")) or f.suffix == ".dockerfile":
            found.add("docker")
        if f.suffix in (".py", ".js", ".mjs", ".ts") and not {"llm", "mcp"} <= found:
            try:
                text = f.read_text(encoding="utf-8", errors="ignore")[:200_000]
            except OSError:
                continue
            found |= {"llm"} if _LLM_SDK.search(text) else set()
            found |= {"mcp"} if _MCP_SDK.search(text) else set()
    return sorted(found)


def semgrep_command(path: str | Path, out: str | Path, profile: str, registry: list[str] | None = None) -> list[str]:
    profiles = auto_profiles(path) if profile == "auto" else [profile]
    for name in profiles:
        if name not in PROFILES:
            raise ValueError(f"unknown profile {name!r} (known: {', '.join(PROFILES)}, auto)")
    if not profiles and not registry:
        raise ValueError(f"no profile matches the files in {path} (PHP, JavaScript / TypeScript, Go, Java, LLM or "
                         "MCP code): pass --profile or --registry")
    cmd = ["uvx", f"semgrep@{SEMGREP_VERSION}", "scan", "--metrics", "off", "--json", "--output", str(out)]
    for name in profiles:
        cmd += ["--config", str(PROFILES[name])]
    for config in registry or []:  # e.g. p/php, p/owasp-top-ten (downloaded from the Semgrep registry)
        if not config.startswith(("p/", "r/")):
            raise ValueError(f"registry configs look like p/<name>: {config!r}")
        cmd += ["--config", config]
    targets = [str(Path(path).resolve())]
    if profiles == ["docker"] and Path(path).is_dir():
        # Semgrep only recognizes Dockerfile and *.dockerfile in a folder: Dockerfile.<variant> and Containerfile are
        # passed by name (only the docker rules run, so reading them as Dockerfiles is right)
        root = Path(path)
        variants = sorted(str(f.resolve()) for f in root.rglob("*") if f.is_file()
                          and not SKIP_DIRS & set(f.relative_to(root).parts)
                          and f.name.lower().startswith(("dockerfile.", "containerfile"))
                          and not f.name.endswith((".dockerignore", ".md")))
        if variants:
            cmd.append("--scan-unknown-extensions")
            targets += variants
    return cmd + targets


class NothingScanned(RuntimeError):
    """Semgrep ran and scanned no file: an empty folder (a volume that is not mounted, a checkout that did not
    happen) or no file of the profile's languages. Not a project with nothing to report (#359)."""


def scan(path: str | Path, out: str | Path, profile: str = "php", registry: list[str] | None = None,
         timeout: int = 1800) -> dict:
    if not Path(path).is_dir():
        raise FileNotFoundError(f"{path} is not a folder")
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(semgrep_command(path, out, profile, registry), capture_output=True, encoding="utf-8", errors="replace",
                          timeout=timeout)
    if proc.returncode not in (0, 1):  # 1 = findings with --error, not a failure
        raise RuntimeError(f"semgrep failed ({proc.returncode}): {proc.stderr.strip()[-800:]}")
    report = json.loads(Path(out).read_text(encoding="utf-8"))
    # Semgrep's report lists the files it scanned (paths.scanned). None: nothing was looked at, which "0 findings"
    # would hide. A report without that list (another version of Semgrep) is not judged.
    scanned = (report.get("paths") or {}).get("scanned") if isinstance(report, dict) else None
    if scanned is not None and not scanned:
        Path(out).unlink(missing_ok=True)      # nothing to ingest: an empty report would read as a clean scan
        raise NothingScanned(f"semgrep scanned no file in {path} with the {profile} profile: nothing was looked at")
    return report


@register("sast", keys={"path", "profile", "registry"})
def scheduled(spec: dict, ctx: Context) -> Path:
    """``sast``: a Semgrep profile on a project folder, scanned in place."""
    scan(spec["path"], ctx.out, profile=spec.get("profile", "php"), registry=as_list(spec.get("registry")))
    return ctx.out
