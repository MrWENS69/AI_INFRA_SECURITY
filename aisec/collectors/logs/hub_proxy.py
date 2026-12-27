"""``hub-proxy-log``: the access log of a web proxy (Squid), and the parts its rotation left.

Read whole at each run: a program that waits for orders may look once an hour, and answer once a day. What is written is
the findings and not the log, which says what every machine of the network asked for.
"""
from __future__ import annotations

import json
from pathlib import Path

from aisec.collectors.base import Context, register
from aisec.core.models import findings_document
from aisec.ingest import hub_proxy


@register("hub-proxy-log", keys={"path", "namespaces"})
def scheduled(spec: dict, ctx: Context) -> Path:
    ours = spec.get("namespaces") or []
    findings = hub_proxy.parse_rotated(spec["path"], [ours] if isinstance(ours, str) else ours)
    ctx.out.write_text(json.dumps(findings_document(findings, include_raw=True, collector=ctx.name), indent=1), encoding="utf-8")
    return ctx.out
