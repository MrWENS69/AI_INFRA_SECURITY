"""AI agents in GitHub Actions workflows that untrusted people can trigger.

An agent (claude-code-action, codex, gemini-cli, aider...) in a job that runs on issues, comments or pull requests
from anyone reads attacker-written text as instructions. What the job can do decides the damage: a write token, a
secret, a shell without limits turn a prompt injection in an issue into a pushed commit, a leaked key or a
published package.

For every job that runs an agent, this module records: the triggers, the token permissions (job, then workflow,
else the repository default), the secrets the job can read, whether the workflow checks who triggered it, the
untrusted event fields interpolated into the agent's inputs or into ``run:`` steps, the flags that let the agent run
anything, and ``pull_request_target`` jobs that check out the pull request's code. Read-only: files are parsed, never
run.
"""
from __future__ import annotations

import re
import time
from pathlib import Path
from typing import Any

import yaml

from aisec.core.targets import leaves, posix_name, present, yaml_of

FORMAT = "aisec-workflow-scan/1"

AGENT_ACTIONS = {  # action (owner/repo prefix, lowercase) -> agent
    "anthropics/claude-code-action": "Claude Code", "anthropics/claude-code-base-action": "Claude Code",
    "openai/codex-action": "Codex", "google-github-actions/run-gemini-cli": "Gemini CLI",
    "google-gemini/gemini-cli-action": "Gemini CLI", "codium-ai/pr-agent": "PR-Agent", "qodo-ai/pr-agent": "PR-Agent",
    "coderabbitai/ai-pr-reviewer": "AI PR reviewer", "sst/opencode/github": "opencode",
}
AGENT_COMMANDS = [
    ("Claude Code", re.compile(r"(^|[\s;&|(])(claude\s+(-p|--print)\b|npx\s+(-y\s+)?@anthropic-ai/claude-code)")),
    ("Codex", re.compile(r"(^|[\s;&|(])(codex\s+(exec|e)\b|npx\s+(-y\s+)?@openai/codex)")),
    ("Gemini CLI", re.compile(r"(^|[\s;&|(])(gemini\s+(-p|--prompt)\b|npx\s+(-y\s+)?@google/gemini-cli)")),
    ("aider", re.compile(r"(^|[\s;&|(])aider\s+.*(--message|-m)\b")),
    ("opencode", re.compile(r"(^|[\s;&|(])opencode\s+run\b")),
    ("goose", re.compile(r"(^|[\s;&|(])goose\s+run\b")),
]
UNTRUSTED_EVENTS = {"issues", "issue_comment", "pull_request_target", "discussion", "discussion_comment",
                    "pull_request_review", "pull_request_review_comment", "workflow_run"}
UNTRUSTED_FIELDS = re.compile(
    r"\$\{\{\s*[^}]*\b(github\.event\.(issue\.(title|body)|comment\.body|review\.body|review_comment\.body|"
    r"pull_request\.(title|body|head\.ref|head\.label)|discussion\.(title|body)|pages\.[^}]*\.page_name|"
    r"commits[^}]*\.message|head_commit\.message|workflow_run\.head_branch)|github\.head_ref)\b[^}]*\}\}")
STRONG_WRITES = {"contents", "actions", "packages", "id-token", "deployments", "workflows", "security-events",
                 "pages", "attestations"}
AUTHOR_CHECK = re.compile(r"author_association|github\.actor\b|github\.triggering_actor|sender\.login|"
                          r"github\.event\.sender\.type|allowed_users|allowed_bots|is-member|permission-level", re.I)
UNRESTRICTED = re.compile(r"--dangerously-skip-permissions|--dangerously-bypass-approvals-and-sandbox|--yolo\b|"
                          r"--approval-mode[=\s]+yolo\b|--trust-all-tools\b|--allow-all-tools\b|"
                          r"--full-auto\b|danger-full-access|bypassPermissions|\bBash\(\*\)|autoAccept\"?\s*:\s*true|"
                          r"(--allowed-?tools|allowed_tools)[=:\s]+[\"']?[^\"'\n]*\bBash\b(?!\()", re.I)
API_KEY_INPUTS = re.compile(r"(anthropic|openai|gemini|google|claude|codex)[_-]?api[_-]?key|claude_code_oauth_token",
                            re.I)


def _events(on: Any) -> list[str]:
    if isinstance(on, str):
        return [on]
    if isinstance(on, list):
        return [str(e) for e in on]
    if isinstance(on, dict):
        return [str(e) for e in on]
    return []


def _permissions(value: Any) -> dict | str | None:
    if value is None:
        return None
    if isinstance(value, str):
        return value                       # read-all / write-all
    if isinstance(value, dict):
        return {str(k): str(v) for k, v in value.items()}
    return None


def _writes(perms: dict | str | None) -> list[str]:
    if perms == "write-all":
        return ["write-all"]
    if isinstance(perms, dict):
        return sorted(k for k, v in perms.items() if v == "write")
    return []


def _text(value: Any) -> str:
    if isinstance(value, dict):
        return "\n".join(f"{k}: {_text(v)}" for k, v in value.items())
    if isinstance(value, list):
        return "\n".join(_text(v) for v in value)
    return "" if value is None else str(value)


def scan_job(job_id: str, job: dict, events: list[str], workflow_perms, workflow_if: str = "") -> dict | None:
    steps = job.get("steps") or []
    agents, agent_inputs, runs = set(), [], []
    checkout_head = False
    for step in steps if isinstance(steps, list) else []:
        if not isinstance(step, dict):
            continue
        uses = str(step.get("uses") or "").lower()
        base = uses.split("@")[0]
        agent = next((name for prefix, name in AGENT_ACTIONS.items() if base == prefix or base.startswith(prefix + "/")),
                     None)
        if agent:
            agents.add(agent)
            agent_inputs.append(_text(step.get("with")))
        if base == "actions/checkout" and re.search(r"github\.event\.pull_request\.head\.(sha|ref)|github\.head_ref",
                                                    _text(step.get("with"))):
            checkout_head = True
        run = str(step.get("run") or "")
        if run:
            runs.append(run)
            for name, pattern in AGENT_COMMANDS:
                if pattern.search(run):
                    agents.add(name)
                    agent_inputs.append(run)
    if not agents:
        return None
    perms = _permissions(job.get("permissions")) if "permissions" in job else workflow_perms
    job_text = _text(job)
    secrets = sorted(set(re.findall(r"\$\{\{\s*secrets\.([A-Za-z0-9_]+)\s*\}\}", job_text)) - {"GITHUB_TOKEN"})
    api_keys = [s for s in secrets if API_KEY_INPUTS.search(s) or re.search(r"(ANTHROPIC|OPENAI|GEMINI|CLAUDE)", s)]
    conditions = " ".join([workflow_if, str(job.get("if") or "")] +
                          [str(s.get("if") or "") for s in steps if isinstance(s, dict)])
    with_text = "\n".join(agent_inputs)
    return {
        "job": job_id, "agents": sorted(agents), "events": events,
        "untrusted_events": sorted(set(events) & UNTRUSTED_EVENTS),
        "permissions": perms if perms is not None else "repository default",
        "writes": _writes(perms), "default_token": perms is None,
        "secrets": [s for s in secrets if s not in api_keys], "agent_keys": api_keys,
        "author_check": bool(AUTHOR_CHECK.search(conditions) or AUTHOR_CHECK.search(with_text)),
        "untrusted_in_prompt": sorted({m.group(1) for m in UNTRUSTED_FIELDS.finditer(with_text)}),
        "untrusted_in_run": sorted({m.group(1) for r in runs for m in UNTRUSTED_FIELDS.finditer(r)}),
        "unrestricted": sorted({m.group(0).strip() for m in UNRESTRICTED.finditer(with_text)}),
        "checkout_pr_head": checkout_head and "pull_request_target" in events,
    }


def scan_file(path: Path) -> dict:
    entry: dict = {"path": posix_name(path), "jobs": [], "error": None}
    try:
        doc = yaml_of(path.read_text(encoding="utf-8"))
    except (yaml.YAMLError, UnicodeDecodeError) as exc:
        entry["error"] = f"{type(exc).__name__}: {str(exc)[:200]}"
        return entry
    if not isinstance(doc, dict):
        return entry
    on = doc.get("on", doc.get(True))      # YAML 1.1 reads a bare `on:` key as the boolean True
    events = _events(on)
    perms = _permissions(doc.get("permissions"))
    for job_id, job in (doc.get("jobs") or {}).items():
        if isinstance(job, dict):
            found = scan_job(str(job_id), job, events, perms)
            if found:
                entry["jobs"].append(found)
    return entry


def discover(paths: list[str | Path]) -> list[Path]:
    present(paths)      # a path that is not there is not a project with nothing to report
    out: list[Path] = []
    for p in map(Path, paths):
        if p.is_dir():
            folder = p / ".github" / "workflows" if (p / ".github" / "workflows").is_dir() else p
            out += sorted(f for f in folder.iterdir() if f.suffix in (".yml", ".yaml") and f.is_file() and not leaves(f, p))
        elif p.is_file():
            out.append(p)
    return out


def scan(paths: list[str | Path]) -> dict:
    return {"format": FORMAT, "collected_at": int(time.time()), "workflows": [scan_file(f) for f in discover(paths)]}
