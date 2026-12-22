"""Dangerous switches in agent framework code and configuration: CrewAI, LangChain / LangGraph, AutoGen / AG2.

Many agents are not MCP clients but framework code. What decides the damage of a prompt injection is what the
framework lets the agent do: run code on the host, call a shell, loop without a limit, skip the human, or load its
prompts from a hub at run time. This module reads Python files (with ``ast``: parsed, never imported or run), CrewAI
YAML agent definitions and AutoGen / AG2 JSON component configurations, and records each switch with its line.

Rules (``kind`` in the inventory):

- ``code-execution-unsandboxed``: CrewAI ``allow_code_execution=True`` with ``code_execution_mode="unsafe"``,
  AutoGen ``code_execution_config`` with ``use_docker`` off, ``LocalCommandLineCodeExecutor`` (code runs on the host),
  ``CodeInterpreterTool(unsafe_mode=True)``
- ``shell-tool``: ``ShellTool``, ``PythonREPLTool``, ``PythonAstREPLTool``, ``load_tools`` with ``terminal`` /
  ``python_repl``
- ``dangerous-flag``: ``allow_dangerous_code`` / ``allow_dangerous_requests`` / ``allow_dangerous_deserialization``
- ``no-human-approval``: AutoGen ``human_input_mode="NEVER"`` on an agent that executes code
- ``unbounded-loop``: ``AgentExecutor(max_iterations=None)``, LangGraph ``recursion_limit`` of 1000 or more
- ``remote-prompt-unpinned``: ``hub.pull("owner/name")`` without a commit: the prompt can change under the agent
"""
from __future__ import annotations

import ast
import fnmatch
import json
import re
import time
from pathlib import Path
from typing import Any

import yaml

from aisec.core.targets import present

FORMAT = "aisec-agent-frameworks/1"
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "site-packages", "__pycache__", ".tox", "dist", "build"}
MAX_BYTES = 1024 * 1024
# a Python file is parsed only when it mentions one of these (most files are skipped without parsing)
_PY_HINT = re.compile(r"crewai|autogen|langchain|langgraph|AgentExecutor|ShellTool|REPLTool|allow_dangerous|"
                      r"CodeExecutor|code_execution_config|recursion_limit")
_JSON_HINT = re.compile(r"LocalCommandLineCodeExecutor|use_docker|human_input_mode")
SHELL_TOOLS = {"ShellTool", "PythonREPLTool", "PythonAstREPLTool"}
SHELL_TOOL_NAMES = {"terminal", "python_repl", "shell"}
DANGEROUS_FLAGS = {"allow_dangerous_code", "allow_dangerous_requests", "allow_dangerous_deserialization"}
RECURSION_LIMIT = 1000


def _name(node: ast.AST) -> str:
    """Called name without its module: crewai.Agent -> Agent."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def _dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Attribute):
        return f"{_dotted(node.value)}.{node.attr}"
    return _name(node)


def _const(node: ast.AST | None) -> Any:
    try:
        return ast.literal_eval(node) if node is not None else None
    except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError):
        return ...  # not a literal (a variable, a call): unknown


def _kw(call: ast.Call, name: str) -> ast.AST | None:
    return next((k.value for k in call.keywords if k.arg == name), None)


def _dict_get(node: ast.AST | None, key: str) -> Any:
    """Value of a key in a dict literal (``{"use_docker": False}``) or a ``dict(use_docker=False)`` call."""
    if isinstance(node, ast.Dict):
        for k, v in zip(node.keys, node.values):
            if k is not None and _const(k) == key:
                return _const(v)
    if isinstance(node, ast.Call) and _name(node.func) == "dict":
        return _const(_kw(node, key))
    return None


def _executes_code(call: ast.Call) -> bool:
    """AutoGen agent with code execution on (a config that is not False, or an executor)."""
    cfg = _kw(call, "code_execution_config")
    return (cfg is not None and _const(cfg) is not False) or _kw(call, "code_executor") is not None


def _high_limit(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= RECURSION_LIMIT


def scan_python(text: str) -> list[dict]:
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return []
    issues = []

    def add(kind: str, node: ast.AST, detail: str) -> None:
        issues.append({"kind": kind, "line": getattr(node, "lineno", 0), "detail": detail})

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name, dotted = _name(node.func), _dotted(node.func)
        if name == "Agent" and _const(_kw(node, "allow_code_execution")) is True \
                and _const(_kw(node, "code_execution_mode")) == "unsafe":
            add("code-execution-unsandboxed", node, "CrewAI agent runs code with code_execution_mode=\"unsafe\" "
                                                     "(on the host, not in Docker)")
        if name == "CodeInterpreterTool" and _const(_kw(node, "unsafe_mode")) is True:
            add("code-execution-unsandboxed", node, "CodeInterpreterTool(unsafe_mode=True) runs code on the host")
        if name == "LocalCommandLineCodeExecutor":
            add("code-execution-unsandboxed", node, "LocalCommandLineCodeExecutor runs generated code on the host "
                                                     "(DockerCommandLineCodeExecutor isolates it)")
        cfg = _kw(node, "code_execution_config")
        if cfg is not None and _dict_get(cfg, "use_docker") is False:
            add("code-execution-unsandboxed", node, f"{name or 'agent'}: code_execution_config with use_docker=False "
                                                     "runs generated code on the host")
        if name in SHELL_TOOLS:
            add("shell-tool", node, f"{name}: the agent gets a shell / Python interpreter")
        if name == "load_tools" and node.args:
            tools = _const(node.args[0])
            hit = sorted(SHELL_TOOL_NAMES & set(tools)) if isinstance(tools, (list, tuple)) else []
            if hit:
                add("shell-tool", node, f"load_tools({', '.join(hit)}): the agent gets a shell / Python interpreter")
        for flag in DANGEROUS_FLAGS:
            if _const(_kw(node, flag)) is True:
                add("dangerous-flag", node, f"{name or dotted}({flag}=True): a safety switch of the framework is off")
        if _const(_kw(node, "human_input_mode")) == "NEVER" and _executes_code(node):
            add("no-human-approval", node, f"{name or 'agent'}: human_input_mode=\"NEVER\" with code execution: "
                                           "generated code runs without anyone reading it")
        if name == "AgentExecutor" and _kw(node, "max_iterations") is not None \
                and _const(_kw(node, "max_iterations")) is None:
            add("unbounded-loop", node, "AgentExecutor(max_iterations=None): the agent loop has no limit")
        if _high_limit(_const(_kw(node, "recursion_limit"))):  # with_config(recursion_limit=...), dict(...)
            add("unbounded-loop", node, f"recursion_limit={_const(_kw(node, 'recursion_limit'))}: LangGraph stops "
                                        "runaway loops at 25 by default")
        if dotted.endswith("hub.pull") and node.args:
            ref = _const(node.args[0])
            if isinstance(ref, str) and ":" not in ref:
                add("remote-prompt-unpinned", node, f"hub.pull(\"{ref[:80]}\") loads the latest prompt at run time "
                                                    "(pin a commit: owner/name:<commit>)")
    for node in ast.walk(tree):  # {"recursion_limit": ...}, inline in invoke() or kept in a variable
        if isinstance(node, ast.Dict) and _high_limit(_dict_get(node, "recursion_limit")):
            add("unbounded-loop", node, f"recursion_limit={_dict_get(node, 'recursion_limit')}: LangGraph stops "
                                        "runaway loops at 25 by default")
    return issues


def _line_of(text: str, needle: str) -> int:
    for n, line in enumerate(text.splitlines(), 1):
        if needle in line:
            return n
    return 0


def scan_crewai_yaml(text: str) -> list[dict]:
    """CrewAI ``config/agents.yaml``: one mapping per agent (role, goal, backstory, switches)."""
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError:
        return []
    if not isinstance(doc, dict):
        return []
    issues = []
    for name, agent in doc.items():
        if not isinstance(agent, dict) or not {"role", "goal"} & set(agent):
            continue
        if agent.get("allow_code_execution") is True and str(agent.get("code_execution_mode", "")).lower() == "unsafe":
            issues.append({"kind": "code-execution-unsandboxed", "line": _line_of(text, f"{name}:"),
                           "detail": f"CrewAI agent {name} runs code with code_execution_mode: unsafe (on the host)"})
    return issues


def _walk_json(doc: Any, path: str = ""):
    if isinstance(doc, dict):
        yield path, doc
        for k, v in doc.items():
            yield from _walk_json(v, f"{path}.{k}" if path else str(k))
    elif isinstance(doc, list):
        for i, v in enumerate(doc):
            yield from _walk_json(v, f"{path}[{i}]")


def scan_autogen_json(text: str) -> list[dict]:
    """AutoGen / AG2 component configurations (AutoGen Studio teams, ``dump_component`` output)."""
    try:
        doc = json.loads(text)
    except (json.JSONDecodeError, RecursionError):
        return []
    issues = []
    for where, obj in _walk_json(doc):
        provider = str(obj.get("provider") or "")
        if provider.endswith("LocalCommandLineCodeExecutor"):
            issues.append({"kind": "code-execution-unsandboxed", "line": _line_of(text, "LocalCommandLineCodeExecutor"),
                           "detail": f"{where or 'component'}: LocalCommandLineCodeExecutor runs generated code on the host"})
        cfg = obj.get("code_execution_config")
        if isinstance(cfg, dict) and cfg.get("use_docker") is False:
            issues.append({"kind": "code-execution-unsandboxed", "line": _line_of(text, "use_docker"),
                           "detail": f"{where or 'agent'}: code_execution_config with use_docker false"})
        if obj.get("human_input_mode") == "NEVER" and (cfg not in (None, False) or obj.get("code_executor")):
            issues.append({"kind": "no-human-approval", "line": _line_of(text, "human_input_mode"),
                           "detail": f"{where or 'agent'}: human_input_mode NEVER with code execution"})
    return issues


_IMPORTS = [("CrewAI", "crewai"), ("AutoGen", "autogen"), ("AutoGen", "ag2"), ("LangGraph", "langgraph"),
            ("LangChain", "langchain")]


def _framework(path: Path, text: str) -> str:
    if path.suffix in (".yaml", ".yml"):
        return "CrewAI"
    if path.suffix == ".json":
        return "AutoGen"
    imported = re.findall(r"^\s*(?:from|import)\s+([A-Za-z_][\w]*)", text, re.M)
    return next((name for name, module in _IMPORTS if any(m.startswith(module) for m in imported)), "")


def discover(paths: list[str | Path], exclude: tuple[str, ...] = ()) -> list[Path]:
    """Python, YAML and JSON files; ``exclude``: globs on paths relative to the folder given (``tests/fixtures/*``)."""
    present(paths)      # a path that is not there is not a project with nothing to report
    files = []
    for p in map(Path, paths):
        if p.is_file():
            files.append(p)
            continue
        for f in sorted(p.rglob("*")):
            rel = f.relative_to(p)
            if f.suffix in (".py", ".yaml", ".yml", ".json") and f.is_file() and not SKIP_DIRS & set(rel.parts) \
                    and not any(fnmatch.fnmatch(rel.as_posix(), pat) for pat in exclude):
                files.append(f)
    return files


def scan_file(path: Path) -> dict | None:
    try:
        if path.stat().st_size > MAX_BYTES:
            return None
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None
    if path.suffix == ".py":
        issues = scan_python(text) if _PY_HINT.search(text) else []
    elif path.suffix in (".yaml", ".yml"):
        issues = scan_crewai_yaml(text) if "allow_code_execution" in text else []
    else:
        issues = scan_autogen_json(text) if _JSON_HINT.search(text) else []
    if not issues:
        return None
    return {"path": str(path), "framework": _framework(path, text), "issues": issues}


def scan(paths: list[str | Path], exclude: tuple[str, ...] = ()) -> dict:
    files = discover(paths, tuple(exclude))
    found = [entry for entry in map(scan_file, files) if entry]
    return {"format": FORMAT, "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "scanned": len(files), "files": found}
