"""Findings -> SARIF 2.1.0, for GitHub code scanning (the repository's Security tab).

Only findings that point at a file of the repository are exported by default (workflows, MCP configurations,
documents, model files, Semgrep / Trivy files...): cloud resources have no place in a code scanning view.
``include_all`` exports the others with a logical location.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from aisec import __version__
from aisec.core.models import Severity
from aisec.core.targets import read_findings
from aisec.exports.rule_texts import rule_text

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "1.0"}


# The scanners that read the files of a project: what they find is in a file.
FILE_SOURCES = {"agent-config", "agent-scan", "docs-scan", "hub-models", "mcp", "model-scan", "scan-training", "semgrep",
                "workflow-scan"}
# The setting each of these rules is about, as it is written in the file.
_SETTING = {"agent-shell-auto-approved": "allow", "agent-mcp-auto-approved": "allow", "agent-tool-auto-approved": "allow",
            "agent-permissions-bypassed": "defaultMode", "agent-never-asks": "approval_policy",
            "agent-no-sandbox": "sandbox_mode", "agent-auto-approve-all": "chat.tools.autoApprove",
            "agent-project-servers-auto-enabled": "enableAllProjectMcpServers"}


def _line(path: Path, finding: dict) -> int:
    """The line of what a finding names in a configuration file or a workflow: an MCP server, a setting, a job. Those
    scanners read a document, not lines. 1 when it is not found: the alert is then on the file, as before."""
    resource = str(finding.get("resource") or "")
    if resource.startswith("mcp-server:"):
        name = re.escape(resource.split(":", 1)[1])
        wanted = rf"""^\s*\[[^\]\n]*\.\s*["']?{name}["']?\s*[.\]]""" if path.suffix == ".toml" else rf'"{name}"\s*:\s*\{{'
    elif resource.startswith("agent-settings:") and finding.get("rule_id") in _SETTING:
        name = re.escape(_SETTING[finding["rule_id"]])
        wanted = rf"^\s*{name}\s*=" if path.suffix == ".toml" else rf'"{name}"\s*:'
    elif resource.startswith("workflow:") and "#" in resource:
        name = re.escape(resource.rsplit("#", 1)[1])
        wanted = rf"""^[ \t]+["']?{name}["']?[ \t]*:[ \t]*(#.*)?$"""
    else:
        return 1
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return 1
    text = re.sub(r"^[ \t]*(//|#).*$", "", text, flags=re.M)     # a commented line is empty, and still counts as one
    jobs = re.search(r"^jobs\s*:", text, re.M) if resource.startswith("workflow:") else None
    found = re.compile(wanted, re.M).search(text, jobs.end() if jobs else 0)
    if not found:
        return 1
    at = found.start() + len(found.group()) - len(found.group().lstrip())      # past the blank lines before it
    return text.count("\n", 0, at) + 1


def named_places(finding: dict) -> list[tuple[str, int]]:
    """(what may be the path of a file, line or 0) in the location of a finding, then in its resource."""
    out = []
    for value in (finding.get("location") or "", finding.get("resource") or ""):
        value = re.sub(r"^(workflow|mcp-config|mcp-server|agent-settings):", "", value).split("#")[0]
        value = re.sub(r" \(project .*\)$", "", value)       # an MCP server set for one project of the file
        m = re.match(r"^(.+?)(?::(\d+))?$", value.strip())
        if m:
            out.append((m.group(1), int(m.group(2) or 0)))
    return out


def _file_location(finding: dict, root: Path) -> tuple[str, int] | None:
    """(path relative to the repository, line) when the finding points at a file inside it. A relative path is looked
    for under the root, then under the current folder: a scan writes the paths it was given."""
    for name, line in named_places(finding):
        for path in dict.fromkeys((root / name, Path(name))):      # an absolute path stays itself
            try:
                if path.is_file():
                    return path.resolve().relative_to(root.resolve()).as_posix(), line or _line(path, finding)
            except (ValueError, OSError):
                continue
    return None


def _shared(texts: list[str], otherwise: str) -> str:
    known = {text for text in texts if text}
    return known.pop() if len(known) == 1 else otherwise


def _rule(rule_id: str, findings: list[dict]) -> dict:
    """What code scanning shows for a rule: it holds for each of its findings, whatever their order."""
    text = rule_text(rule_id, [str(f.get("title") or "") for f in findings])
    fixes = dict.fromkeys(str(f["remediation"]) for f in findings if f.get("remediation"))
    worst = max((str(f.get("severity", "medium")).lower() for f in findings), key=lambda s: Severity.parse(s))
    tags = dict.fromkeys(str(t) for f in findings for t in f.get("tags", []))
    return {
        "id": rule_id, "name": re.sub(r"[^A-Za-z0-9]+", "", rule_id.title())[:100] or "Finding",
        "shortDescription": {"text": text[:200]},
        "fullDescription": {"text": _shared([str(f.get("description") or "") for f in findings], text)[:1000]},
        "help": {"text": ("\n\n".join(fixes) or "See the aisec report for the proposal.")[:2000]},
        # SARIF tags must be unique (uniqueItems): code scanning rejects the whole file otherwise
        # taxonomy tags (owasp-llm01, owasp-asi02, atlas-aml.t0051.001) first: the cap must not drop them
        "properties": {"tags": list(dict.fromkeys(["security", *sorted(
            tags, key=lambda t: not t.startswith(("owasp-", "atlas-")))]))[:9],
                       "security-severity": SECURITY_SEVERITY.get(worst, "5.5")},
    }


def to_sarif(findings: list[dict], root: str | Path = ".", include_all: bool = False,
             version: str = __version__) -> dict:
    root = Path(root)
    by_rule: dict[str, list[dict]] = {}
    results = []
    for f in findings:
        where = _file_location(f, root)
        if where is None and not include_all:
            continue
        sev = str(f.get("severity", "medium")).lower()
        rule_id = str(f.get("rule_id") or "aisec")
        by_rule.setdefault(rule_id, []).append(f)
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
                            "rules": [_rule(rule_id, mine) for rule_id, mine in by_rule.items()]}},
        # no `uri`: it would be a path of the machine that ran the export. SARIF 2.1.0 (3.14.14) lets it be left out
        "originalUriBaseIds": {"%SRCROOT%": {"description": {"text": "The root of the scanned repository."}}},
        "results": results}]}


def selected(findings_file: str | Path, min_severity: str = "low", this_run_only: bool = False) -> list[dict]:
    """The findings of the run, and the ones still open that it did not read again (``this_run_only`` leaves
    those out): in code scanning, an alert that an upload does not report is closed (#386)."""
    floor = Severity.parse(min_severity)
    return [f for f in read_findings(findings_file, still_open=not this_run_only)
            if Severity.parse(f.get("severity")) >= floor]


# the findings about a file that is gone: not to find it is what they say
_GONE = {"agent-config-removed", "training-code-removed"}
# what reads as the path of a file: not a model of the Hub, a format, a row or the tool of a server
_PATH = re.compile(r"(?!MCP server )(?:[A-Za-z]:[\\/])?[^:]*[\\/.][^:]*")


def _place(finding: dict, root: Path) -> str:
    """Where the file of a finding is: "in" the root, "lost" (it is in the current folder and not in the root, or
    nowhere: the root or the folder of the command is not the right one), "elsewhere" (a file kept out of the
    repository, or removed since) or "" for a finding that names no file."""
    if _file_location(finding, root):
        return "in"
    names = [name for name, _ in named_places(finding)]
    found = [path for name in names for path in (root / name, Path(name)) if _exists(path)]
    if found:
        files = [path.resolve() for path in found if path.is_file()]
        return ("lost" if any(p.is_relative_to(Path.cwd().resolve()) for p in files) else "elsewhere") if files else ""
    if finding.get("rule_id") in _GONE:
        return "elsewhere"
    return "lost" if any(_PATH.fullmatch(name) for name in names) else ""


def _exists(path: Path) -> bool:
    try:
        return path.exists()
    except (ValueError, OSError):       # a name too long, or that cannot be a path
        return False


def not_placed(findings: list[dict], root: str | Path = ".") -> tuple[list[dict], list[dict]]:
    """When no finding is on a file of the root: the ones whose file is lost, and the ones on files kept elsewhere."""
    places = [(f, _place(f, Path(root))) for f in findings]
    if any(place == "in" for _, place in places):
        return [], []
    known = [(f, place) for f, place in places if f.get("source") in FILE_SOURCES
             and not str(f.get("rule_id") or "").startswith("not-tested:")]
    return [f for f, place in known if place == "lost"], [f for f, place in known if place == "elsewhere"]


def latest_findings(out_dir: str | Path) -> Path | None:
    runs = sorted(Path(out_dir).glob("findings-run*.json"), key=lambda p: int(re.sub(r"\D", "", p.stem) or 0))
    return runs[-1] if runs else None


def export(findings_file: str | Path, out: str | Path, root: str | Path = ".", include_all: bool = False,
           min_severity: str = "low", this_run_only: bool = False) -> dict:
    sarif = to_sarif(selected(findings_file, min_severity, this_run_only), root, include_all)
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    Path(out).write_text(json.dumps(sarif, indent=1), encoding="utf-8")
    return sarif
