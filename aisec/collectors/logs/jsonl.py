"""JSON-lines logs followed between runs: ``falco-log`` (Falco ``file_output``), ``mcp-gateway-log`` (the decisions
of ``aisec mcp-gateway``), ``llm-gateway-log`` (LiteLLM / OpenAI-compatible gateway logs) and ``otel-genai-log``
(OpenTelemetry GenAI traces in OTLP JSON, from the Collector's file exporter). Each run writes the lines added
since the previous one."""
from __future__ import annotations

import json
from pathlib import Path

from aisec.collectors.base import Context, register

FOLLOW_MAX_BYTES = 50 * 1024 * 1024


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
    state = json.loads(state_file.read_text()) if state_file.is_file() else {}
    st = log_path.stat()
    offset = int(state.get("offset", 0)) if state.get("inode") == st.st_ino and st.st_size >= int(state.get("offset", 0)) else 0
    with log_path.open("rb") as fh:
        fh.seek(offset)
        chunk = fh.read(FOLLOW_MAX_BYTES)
    complete = chunk[: chunk.rfind(b"\n") + 1]           # a line being written stays for the next run
    state_file.write_text(json.dumps({"inode": st.st_ino, "offset": offset + len(complete)}))
    lines = [line for line in complete.decode("utf-8", errors="replace").split("\n") if line.startswith("{")]
    if not lines:
        return None
    target = out.with_suffix(".jsonl")
    target.write_text("\n".join(lines) + "\n")
    return target
