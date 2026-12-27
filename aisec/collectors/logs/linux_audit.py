"""``linux-audit-log``: the audit log of a Linux machine (auditd) that serves models, and the parts its rotation left.

Read whole at each run: which account runs the model server is known from its last start, which may be days old. What is
written is the findings and not the log, which says what every account of the machine did. The log is readable by root,
or by the group that ``log_group`` names in auditd.conf (``adm`` on Debian and Ubuntu).
"""
from __future__ import annotations

import json
from pathlib import Path

from aisec.collectors.base import Context, register
from aisec.core.models import findings_document
from aisec.ingest import linux_audit


@register("linux-audit-log", keys={"path"})
def scheduled(spec: dict, ctx: Context) -> Path:
    findings = linux_audit.parse_rotated(spec["path"])
    ctx.out.write_text(json.dumps(findings_document(findings, include_raw=True, collector=ctx.name), indent=1), encoding="utf-8")
    return ctx.out
