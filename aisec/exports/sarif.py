"""Findings -> SARIF 2.1.0, for GitHub code scanning (the repository's Security tab).

Only findings that point at a file of the repository are exported by default (workflows, MCP configurations,
documents, model files, Semgrep / Trivy files...): cloud resources have no place in a code scanning view.
``include_all`` exports the others with a logical location.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from aisec.core.models import Severity
from aisec.core.targets import read_findings

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "1.0"}


def _file_location(finding: dict, root: Path) -> tuple[str, int] | None:
    """(path relative to the repository, line) when the finding points at a file inside it."""
    for value in (finding.get("location") or "", finding.get("resource") or ""):
        value = re.sub(r"^(workflow|mcp-config|mcp-server|agent-settings):", "", value).split("#")[0]
        m = re.match(r"^(.+?)(?::(\d+))?$", value.strip())
        if not m or not m.group(1):
            continue
        candidate = Path(m.group(1))
        path = candidate if candidate.is_absolute() else root / candidate
        try:
            if path.is_file():
                return path.resolve().relative_to(root.resolve()).as_posix(), int(m.group(2) or 1)
        except (ValueError, OSError):
            continue
    return None


def to_sarif(findings: list[dict], root: str | Path = ".", include_all: bool = False, version: str = "0") -> dict:
    root = Path(root)
    rules: dict[str, dict] = {}
    results = []
    for f in findings:
        where = _file_location(f, root)
        if where is None and not include_all:
            continue
        sev = str(f.get("severity", "medium")).lower()
        rule_id = str(f.get("rule_id") or "aisec")
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id, "name": re.sub(r"[^A-Za-z0-9]+", "", rule_id.title())[:100] or "Finding",
                "shortDescription": {"text": str(f.get("title", rule_id))[:200]},
                "fullDescription": {"text": str(f.get("description") or f.get("title", ""))[:1000]},
                "help": {"text": str(f.get("remediation") or "See the aisec report for the proposal.")[:2000]},
                # SARIF tags must be unique (uniqueItems): code scanning rejects the whole file otherwise
                # taxonomy tags (owasp-llm01, owasp-asi02, atlas-aml.t0051.001) first: the cap must not drop them
                "properties": {"tags": list(dict.fromkeys(["security", *sorted(
                    (str(t) for t in f.get("tags", [])), key=lambda t: not t.startswith(("owasp-", "atlas-")))]))[:9],
                               "security-severity": SECURITY_SEVERITY.get(sev, "5.5")},
            }
        result = {
            "ruleId": rule_id, "level": LEVEL.get(sev, "warning"),
            "message": {"text": f"{f.get('title', '')}. {str(f.get('description') or '')[:1500]}".strip()},
            "partialFingerprints": {"aisecFingerprint/v1": str(f.get("fingerprint", ""))},
            "properties": {"source": f.get("source"), "priority": f.get("priority"), "score": f.get("score")},
        }
        if f.get("not_read_again"):     # still open, and not read by the run of this file (#386)
            result["properties"]["notReadAgain"] = {"lastRun": f.get("last_run"), "input": f.get("origin")}
        if where:
            result["locations"] = [{"physicalLocation": {
                "artifactLocation": {"uri": where[0], "uriBaseId": "%SRCROOT%"},
                "region": {"startLine": max(1, where[1])}}}]
        else:
            result["locations"] = [{"logicalLocations": [{"name": str(f.get("resource", ""))[:200], "kind": "resource"}]}]
        results.append(result)
    return {"$schema": SCHEMA, "version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "aisec", "version": version, "informationUri": "https://github.com/MrWENS69/AI_INFRA_SECURITY",
                            "rules": list(rules.values())}},
        "originalUriBaseIds": {"%SRCROOT%": {"uri": root.resolve().as_uri() + "/"}},
        "results": results}]}


def latest_findings(out_dir: str | Path) -> Path | None:
    runs = sorted(Path(out_dir).glob("findings-run*.json"), key=lambda p: int(re.sub(r"\D", "", p.stem) or 0))
    return runs[-1] if runs else None


def export(findings_file: str | Path, out: str | Path, root: str | Path = ".", include_all: bool = False,
           min_severity: str = "low", this_run_only: bool = False) -> dict:
    """The findings of the run, and the ones still open that it did not read again (``this_run_only`` leaves
    those out): in code scanning, an alert that an upload does not report is closed (#386)."""
    floor = Severity.parse(min_severity)
    findings = [f for f in read_findings(findings_file, still_open=not this_run_only)
                if Severity.parse(f.get("severity")) >= floor]
    sarif = to_sarif(findings, root, include_all)
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    Path(out).write_text(json.dumps(sarif, indent=1))
    return sarif
