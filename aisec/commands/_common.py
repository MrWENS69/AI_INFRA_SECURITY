"""Helpers shared by the command modules."""
from __future__ import annotations

import json
from pathlib import Path


def _print_json(data) -> None:
    print(json.dumps(data, indent=2, ensure_ascii=False, default=str))


def _write_findings(path: str, findings, **meta) -> None:
    from aisec.core.models import findings_document

    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(findings_document(findings, **meta), indent=1, default=str), encoding="utf-8")
    print(f"findings: {path} (feed it to `aisec run --input`)")


def _print_findings(findings) -> None:
    for f in sorted(findings, key=lambda f: -int(f.severity)):
        print(f"  {f.severity.label:<8} {f.rule_id[:60]:<60} {f.title[:70]}")
