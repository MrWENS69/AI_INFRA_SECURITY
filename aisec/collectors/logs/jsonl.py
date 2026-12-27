"""JSON-lines logs. Followed between runs: ``falco-log`` (Falco ``file_output``), ``mcp-gateway-log`` (the decisions
of ``aisec mcp-gateway``), ``llm-gateway-log`` (LiteLLM / OpenAI-compatible gateway logs) and ``otel-genai-log``
(OpenTelemetry GenAI traces in OTLP JSON, from the Collector's file exporter). Each run writes the lines added
since the previous one. Read whole at each run: ``open-webui-log`` (the audit log of Open WebUI), because a client that
changes a history is told from the ones that signed in before it, days earlier."""
from __future__ import annotations

import json
import os
from pathlib import Path

from aisec.collectors.base import Context, register
from aisec.core.models import findings_document
from aisec.ingest import open_webui

FOLLOW_MAX_BYTES = 50 * 1024 * 1024


def _where_it_stopped(state_file: Path) -> dict:
    """A state that cannot be read (a full disk left it empty) reads the log again from its beginning: a line seen
    twice is the same finding, a line skipped is an alert nobody gets."""
    try:
        state = json.loads(state_file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return state if isinstance(state, dict) else {}


@register("otel-genai-log", keys={"path"})
@register("llm-gateway-log", keys={"path"})
@register("falco-log", keys={"path"})
@register("mcp-gateway-log", keys={"path"})
def scheduled(spec: dict, ctx: Context) -> Path | None:
    """New lines of a JSON-lines log (Falco file_output, the MCP gateway log) since the last run; a rotated file
    restarts from the beginning; a line still being written waits for the next run."""
    out, name = ctx.out, ctx.name
    log_path = Path(spec["path"])
    state_file = out.parent / f"{name}.offset.json"
    state = _where_it_stopped(state_file)
    st = log_path.stat()
    offset = int(state.get("offset", 0)) if state.get("inode") == st.st_ino and st.st_size >= int(state.get("offset", 0)) else 0
    with log_path.open("rb") as fh:
        fh.seek(offset)
        chunk = fh.read(FOLLOW_MAX_BYTES)
    complete = chunk[: chunk.rfind(b"\n") + 1]           # a line being written stays for the next run
    lines = [line for line in complete.decode("utf-8", errors="replace").split("\n") if line.startswith("{")]
    target = out.with_suffix(".jsonl")
    if lines:
        target.write_text("\n".join(lines) + "\n", encoding="utf-8")
    # the lines are safe before the log is said to be read up to there, and the state is replaced in one step
    written = state_file.with_suffix(".new")
    written.write_text(json.dumps({"inode": st.st_ino, "offset": offset + len(complete)}), encoding="utf-8")
    os.replace(written, state_file)
    return target if lines else None


@register("open-webui-log", keys={"path"})
def open_webui_log(spec: dict, ctx: Context) -> Path:
    """The whole audit log and the parts its rotation left beside it. What is written is the findings, not the log: it
    says who did what all day, and may hold what people wrote."""
    findings = open_webui.parse(open_webui.read(spec["path"]))
    ctx.out.write_text(json.dumps(findings_document(findings, include_raw=True, collector=ctx.name), indent=1), encoding="utf-8")
    return ctx.out
