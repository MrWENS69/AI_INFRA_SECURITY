"""``access-log``: the access log of a web server or of a model server, and the parts its rotation left.

Read whole at each run. What is written is the findings and not the log, which holds the address of every visitor: only the
clients that looked for AI services are in them.
"""
from __future__ import annotations

import json
from pathlib import Path

from aisec.collectors.base import Context, register
from aisec.core.models import findings_document
from aisec.ingest import access_log


@register("access-log", keys={"path"})
def scheduled(spec: dict, ctx: Context) -> Path:
    findings = access_log.parse_rotated(spec["path"])
    ctx.out.write_text(json.dumps(findings_document(findings, include_raw=True, collector=ctx.name), indent=1), encoding="utf-8")
    return ctx.out
