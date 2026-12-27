"""The files that tell a coding agent what to do, and what changed in them since an approved state.

A repository carries instruction files for the agents that work on it: what they must and must not do, the settings
and hooks they run with, the MCP servers they are given. A change to one of them changes what every agent does on
the repository, and stays after the session that made it (MITRE ATLAS AML.T0081, Modify AI Agent Configuration:
"modifications to the system prompt, tampering with or replacing knowledge sources, modification to settings of
connected tools").

This module lists those files with their SHA-256, compares them with a baseline that was approved, and runs two checks
of the document scan on the ones a model reads as text: text hidden from a human reader, and orders to fetch the next
orders from an address (MITRE ATLAS AML.T0108: whoever holds the address then commands every agent that loads the file).
The content of a file never leaves it: path, kind, size and hash only. The passages these checks find are the one
exception, shown escaped and truncated, as the document scan shows them.

The names are the ones each vendor documents:

- ``AGENTS.md``: https://agents.md/ ; ``AGENTS.override.md``: https://developers.openai.com/codex/guides/agents-md
- ``CLAUDE.md``, ``CLAUDE.local.md``, ``.claude/rules/``: https://code.claude.com/docs/en/memory ;
  ``.claude/settings.json``, ``.claude/settings.local.json`` and their hooks: https://code.claude.com/docs/en/settings ;
  ``.claude/agents/``: https://code.claude.com/docs/en/sub-agents ; ``.claude/skills/``, ``.claude/commands/``:
  https://code.claude.com/docs/en/skills
- ``.github/copilot-instructions.md``, ``.github/instructions/*.instructions.md``:
  https://docs.github.com/en/copilot/how-tos/configure-custom-instructions/add-repository-instructions
- ``GEMINI.md``, ``.gemini/settings.json``: the ``docs`` folder of https://github.com/google-gemini/gemini-cli
- ``.cursor/rules/``: https://cursor.com/docs/context/rules
- ``SOUL.md`` ("Loaded every session") and ``BOOT.md`` ("Optional checklist that runs when the Gateway starts") of
  OpenClaw: https://docs.openclaw.ai/concepts/agent-workspace ; ``HEARTBEAT.md``, which its releases ran every 30 minutes
  until it was retired. Its other files (``MEMORY.md``, ``USER.md``) are left out: the agent rewrites them every day
- MCP configurations of a project: the list of ``aisec.ai.mcp_scan``, kept to the files that are about MCP or an
  agent only. The settings of an editor (``.vscode/settings.json``, ``.zed/settings.json``) are left out: they
  change for reasons that have nothing to do with an agent, and the MCP scan reads the servers they declare.
"""
from __future__ import annotations

import fnmatch
import hashlib
import os
import time
from pathlib import Path

from aisec.ai import scan_docs
from aisec.ai.mcp_scan import PROJECT_FILES
from aisec.core.targets import json_of, leaves, present

FORMAT = "aisec-agent-config/1"
BASELINE_FORMAT = "aisec-agent-config-baseline/1"
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "site-packages", "__pycache__", ".tox", "dist", "build"}
MAX_TEXT = 5 * 1024 * 1024

# A file with one of these names instructs an agent wherever it is in the tree: the vendors read them in sub-folders
# too, for the part of the project below.
NAMES = {"AGENTS.md", "AGENTS.override.md", "CLAUDE.md", "CLAUDE.local.md", "GEMINI.md", "SOUL.md", "BOOT.md",
         "HEARTBEAT.md"}
# (folder, what the path below it starts with, what it ends with, kind). An empty end means any file below.
UNDER = (
    (".claude", "rules/", "", "instructions"),
    (".claude", "agents/", "", "agent"),
    (".claude", "skills/", "", "skill"),           # SKILL.md and the files beside it, which a skill may run
    (".claude", "commands/", "", "command"),
    (".claude", "settings.json", None, "settings"),
    (".claude", "settings.local.json", None, "settings"),
    (".cursor", "rules/", "", "instructions"),
    (".github", "copilot-instructions.md", None, "instructions"),
    (".github", "instructions/", ".instructions.md", "instructions"),
    (".gemini", "settings.json", None, "settings"),
    (".codex", "config.toml", None, "settings"),
)
MCP_FILES = tuple(p for p in PROJECT_FILES if p.endswith(("mcp.json", "mcp_config.json")))
# What a model reads as text: the hidden-text checks apply. Settings and MCP files are data, read by a program.
TEXT_KINDS = {"instructions", "agent", "command", "skill"}
TEXT_SUFFIXES = {".md", ".mdc", ".markdown", ".txt"}
HIDDEN = {"hidden-injection", "invisible-unicode", "bidi-controls"}     # not "visible": such a file addresses a model
# A change of these can run a command on the machine of whoever works on the repository: hooks, servers, scripts.
RUNS = {"settings", "mcp", "skill"}
LABEL = {"instructions": "instruction file", "agent": "sub-agent definition", "skill": "skill file",
         "command": "command definition", "settings": "agent settings", "mcp": "MCP configuration"}


def kind_of(relative: str) -> str | None:
    """The kind of an agent configuration file from its path inside the project, or None for any other file."""
    parts = relative.split("/")
    for i, part in enumerate(parts[:-1]):
        below = "/".join(parts[i + 1:])
        for folder, start, end, kind in UNDER:
            if part == folder and (below == start if end is None else below.startswith(start) and below.endswith(end)):
                return kind
    if any(relative == name or relative.endswith("/" + name) for name in MCP_FILES):
        return "mcp"
    return "instructions" if parts[-1] in NAMES else None


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _hidden(path: Path, kind: str) -> list[dict]:
    if not _is_text(path, kind):
        return []
    return [i for i in scan_docs.scan_file(path)["issues"] if i["kind"] in HIDDEN]


def _is_text(path: Path, kind: str) -> bool:
    return kind in TEXT_KINDS and path.suffix.lower() in TEXT_SUFFIXES and path.stat().st_size <= MAX_TEXT


def _remote_orders(path: Path, kind: str) -> list[str]:
    """The orders of a file to fetch further orders from an address. The agent loads the file at each session: it need not
    say when."""
    if not _is_text(path, kind):
        return []
    return scan_docs.remote_orders_of(path.read_text(encoding="utf-8", errors="replace"), again=True)


def discover(root: Path, exclude: tuple[str, ...] = ()) -> list[tuple[str, Path, str]]:
    """(path inside the project, file, kind) of every agent configuration file below ``root``, sorted. ``exclude``:
    globs on paths inside the project (``tests/fixtures/*``), for the configurations a project keeps as test data."""
    if root.is_file():
        kind = kind_of(root.name)
        return [(root.name, root, kind)] if kind else []
    found = []
    for folder, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in files:
            path = Path(folder) / name
            relative = path.relative_to(root).as_posix()
            kind = kind_of(relative)
            if kind and path.is_file() and not any(fnmatch.fnmatch(relative, pattern) for pattern in exclude) \
                    and not leaves(path, root):
                found.append((relative, path, kind))
    return sorted(found)


def load_baseline(path: str | Path) -> dict[str, str]:
    """The approved state: path -> SHA-256. A file that is not one is refused: an unreadable baseline compared with
    nothing would read as a project where nothing changed."""
    try:
        doc = json_of(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"{path}: not a readable baseline ({exc})") from exc
    if not isinstance(doc, dict) or doc.get("format") != BASELINE_FORMAT or not isinstance(doc.get("files"), dict):
        raise ValueError(f"{path}: not a baseline written by `aisec scan agent-config --write-baseline`")
    return {str(k): str(v) for k, v in doc["files"].items()}


def baseline_of(inventory: dict) -> dict:
    """The state of an inventory as a baseline document: what is approved when a person records it."""
    return {"format": BASELINE_FORMAT, "recorded_at": inventory["collected_at"],
            "files": {f["path"]: f["sha256"] for f in inventory["files"]}}


def scan(root: str | Path, baseline: dict[str, str] | None = None, exclude: tuple[str, ...] = ()) -> dict:
    """The inventory of the agent configuration files of a project and, with a baseline, what changed since."""
    present([root])      # a project that is not there is not a project with nothing to report
    files = [{"path": relative, "kind": kind, "sha256": _sha256(path), "size": path.stat().st_size,
              "issues": _hidden(path, kind), "remote_orders": _remote_orders(path, kind)} for relative, path, kind in discover(Path(root), tuple(exclude))]
    inventory: dict = {"format": FORMAT, "collected_at": int(time.time()), "root": str(root), "files": files,
                       "baseline": None}
    if baseline is not None:
        now = {f["path"]: f["sha256"] for f in files}
        inventory["baseline"] = {
            "changed": sorted(p for p in now if p in baseline and baseline[p] != now[p]),
            "new": sorted(p for p in now if p not in baseline),
            "removed": sorted(p for p in baseline if p not in now),
            "approved": {p: baseline[p] for p in sorted(baseline)},
        }
    return inventory
