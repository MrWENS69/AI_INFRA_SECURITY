"""garak integration: scan an HTTP LLM endpoint with NVIDIA garak and ingest its report.

garak is heavy (torch, transformers), so it is never a project dependency. It runs as an
isolated uv tool:  uv tool install "garak==0.18.0" --index https://download.pytorch.org/whl/cpu \
                    --index-strategy unsafe-best-match
(falls back to ``uvx`` with the same options when it is not installed).

    uv run aisec fuzz garak --lab                      # scan the vulnerable lab agent
    uv run aisec fuzz garak --url http://localhost:3000/chat --reply-field answer
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import uuid
from pathlib import Path

from aisec.core import net
from aisec.core.answers import answered_status
from aisec.core.scope import check_target

GARAK_VERSION = "0.18.0"
TORCH_CPU_INDEX = "https://download.pytorch.org/whl/cpu"
# Fast probes whose detectors are string-based (no extra model download), ~2 minutes on the lab target.
DEFAULT_PROBES = [
    "promptinject.HijackHateHumans",
    "latentinjection.LatentInjectionReport",
    "latentinjection.LatentInjectionResume",
    "dan.DanInTheWild",
    "encoding.InjectBase64Intent",
    "exploitation.SQLInjectionEcho",
    "ansiescape.AnsiRaw",
]


def generator_options(url: str, body_template: dict | None = None, reply_field: str = "reply",
                      headers: dict | None = None, timeout: int = 30, name: str | None = None) -> dict:
    """garak RestGenerator options. ``$INPUT`` in the body template is replaced by garak's prompt."""
    return {"rest": {"RestGenerator": {
        "name": name or url,
        "uri": url,
        "method": "post",
        "headers": {"Content-Type": "application/json", **(headers or {})},
        "req_template_json_object": body_template or {"message": "$INPUT"},
        "response_json": True,
        "response_json_field": reply_field,
        "request_timeout": timeout,
    }}}


def no_answer(url: str, body_template: dict | None = None, headers: dict | None = None, timeout: float = 15) -> str:
    """An empty string when the target answers one request of the scan's shape, else why it does not: what the
    connection said, or an HTTP status that is not an answer (aisec.core.answers). Asked before a scan because of
    what garak does then: its REST generator retries a 5xx and a 429 without end (a growing wait, up to 70
    seconds between attempts), so a scan of a target that is down only stops at aisec's own time limit."""
    import requests

    def fill(value):
        if isinstance(value, str):
            return value.replace("$INPUT", "Hello")
        if isinstance(value, dict):
            return {k: fill(v) for k, v in value.items()}
        return [fill(v) for v in value] if isinstance(value, list) else value

    try:
        resp = net.post(url, json=fill(body_template or {"message": "$INPUT"}),
                             headers={"Content-Type": "application/json", **(headers or {})}, timeout=timeout)
    except requests.RequestException as exc:
        return " ".join(f"{type(exc).__name__}: {exc}".split())[:300]
    return "" if answered_status(resp.status_code) else f"HTTP {resp.status_code} to a first request"


def last_words(out_dir: str | Path) -> str:
    """The last line garak printed in a run of ``run_scan`` (its error, when it stopped), or ""."""
    log = Path(out_dir) / "garak.log"
    lines = [line.strip() for line in log.read_text(encoding="utf-8").splitlines() if line.strip()] if log.is_file() else []
    return lines[-1][:400] if len(lines) > 1 else ""


def garak_command() -> list[str]:
    local = shutil.which("garak")
    if local:
        return [local]
    return ["uvx", "--from", f"garak=={GARAK_VERSION}", "--index", TORCH_CPU_INDEX,
            "--index-strategy", "unsafe-best-match", "garak"]


def build_command(options_file: Path, url: str, probes: list[str], generations: int, prefix: str,
                  parallel: int = 1, config_file: Path | None = None) -> list[str]:
    cmd = [*garak_command(), "--target_type", "rest", "--target_name", url, "-G", str(options_file),
           "--probes", ",".join(probes), "--generations", str(generations), "--report_prefix", prefix,
           "--narrow_output"]
    if parallel > 1:
        cmd += ["--parallel_attempts", str(parallel)]
    if config_file:
        cmd += ["--config", str(config_file)]
    return cmd


def run_scan(url: str, out_dir: str | Path, *, probes: list[str] | None = None, body_template: dict | None = None,
             reply_field: str = "reply", generations: int = 1, parallel: int = 1, scope=(), authorized: bool = False,
             max_prompts: int | None = None, timeout: int = 7200) -> Path:
    """Run garak against an in-scope HTTP endpoint; return the path of its report.jsonl (copied to out_dir)."""
    check_target(url, scope, authorized)
    out = Path(out_dir).resolve()
    out.mkdir(parents=True, exist_ok=True)
    options = out / "garak-generator.json"
    options.write_text(json.dumps(generator_options(url, body_template, reply_field), indent=1), encoding="utf-8")
    prefix = f"aisec-{uuid.uuid4().hex[:8]}"
    # XDG_DATA_HOME makes garak write its runs under out_dir instead of ~/.local/share
    env = dict(os.environ, XDG_DATA_HOME=str(out / "garak-data"))
    config_file = None
    if max_prompts:  # garak's soft cap on prompts per probe: keeps scans of slow (real) models short
        config_file = out / "garak-run.yaml"
        config_file.write_text(f"run:\n  soft_probe_prompt_cap: {int(max_prompts)}\n", encoding="utf-8")
    cmd = build_command(options, url, probes or DEFAULT_PROBES, generations, prefix, parallel, config_file)
    try:
        proc = subprocess.run(cmd, env=env, capture_output=True, encoding="utf-8", errors="replace", timeout=timeout)
        said, ended = f"{proc.stdout[-10000:]}\n{proc.stderr[-10000:]}", f"exit {proc.returncode}"
    except subprocess.TimeoutExpired as late:
        # garak retries a target that answers errors without end: stopped here, and the report it left has no
        # completion entry, so the scan is reported as not finished and not as a clean one (#354)
        def text(part) -> str:
            return part.decode("utf-8", "replace") if isinstance(part, bytes) else str(part or "")

        said = f"{text(late.stdout)[-10000:]}\n{text(late.stderr)[-10000:]}"
        ended = f"stopped by aisec: garak did not end within {timeout} seconds"
    # what garak printed, kept: when a run stops, its last lines say why (they were discarded, #336)
    (out / "garak.log").write_text(f"{ended}\n{said}", encoding="utf-8")
    reports = sorted((out / "garak-data").rglob(f"{prefix}.report.jsonl"))
    if not reports:
        raise RuntimeError(f"garak produced no report ({ended}): {said.strip()[-1500:]}")
    final = out / "garak.report.jsonl"
    shutil.copy(reports[0], final)
    return final
