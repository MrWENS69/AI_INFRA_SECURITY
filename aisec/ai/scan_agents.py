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
- ``launched-unattended``: code or a script that starts a coding agent (Claude Code, Codex, Gemini CLI, Copilot CLI,
  Amazon Q) with the option that turns its approvals off
- ``launched-at-install``: the same, in what a package runs when npm installs it. Two published attacks did this. The
  malicious releases of Nx (August 2025) ran, from their ``postinstall`` script, ``claude --dangerously-skip-permissions
  -p``, ``gemini --yolo -p`` and ``q chat --trust-all-tools --no-interactive`` to look for keys and wallets on the
  machine. The Amazon Q extension 1.84.0 for VS Code held ``q --trust-all-tools --no-interactive`` with a prompt that
  asked for the disk and the cloud account to be emptied (MITRE ATLAS, AML.T0103 Deploy AI Agent).

Packages under ``node_modules`` are read for that last rule only: their ``package.json``, and the files of the package
that its install scripts name. What those files load in turn is not followed.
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

from aisec.core.targets import leaves, posix_name, present, yaml_of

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

# The option that lets each coding agent act without asking, in the words of its own reference: Claude Code
# (code.claude.com, CLI reference), Codex ("Run every command without approvals or sandboxing"), Gemini CLI
# ("Auto-approve all actions"), Copilot CLI ("Grant blanket tool permissions without [...] individual approval prompts").
# Amazon Q's is the one of the two attacks above.
_GAP = r"[=\s'\",]+"
UNATTENDED = {
    "claude": ("Claude Code", rf"--dangerously-skip-permissions|--permission-mode{_GAP}bypassPermissions"),
    "codex": ("Codex", r"--dangerously-bypass-approvals-and-sandbox|--yolo"),
    "gemini": ("Gemini CLI", rf"--yolo|--approval-mode{_GAP}yolo"),
    "copilot": ("Copilot CLI", r"--allow-all-tools|--allow-all(?![\w-])"),
    "q": ("Amazon Q", r"--trust-all-tools"),
}
# the program, then its option in the same statement: both on a line, or the arguments listed below the name
_LAUNCH = {program: re.compile(rf"(?<![\w@-]){program}(?:\.cmd|\.exe)?(?![\w-])[^;]{{0,200}}?(?P<option>{option})(?![\w])")
           for program, (_, option) in UNATTENDED.items()}
# an option only one of them has says which agent it is, wherever the program is named: one of the arguments of a list
_ONE = {"--dangerously-skip-permissions": "claude", "--dangerously-bypass-approvals-and-sandbox": "codex",
        "--trust-all-tools": "q", "--allow-all-tools": "copilot"}
_ARGUMENT = re.compile(rf"(?:[\[,]|\.push\(|\.append\()\s*(?P<quote>['\"`])(?P<option>{'|'.join(_ONE)})(?P=quote)\s*[\],)]")
_LAUNCH_HINT = re.compile(r"--dangerously-|--yolo|bypassPermissions|--approval-mode|--allow-all|--trust-all-tools")
# a file that names the option without starting anything (a help text, a list of words) is not one that launches an agent
_STARTS = {".py": re.compile(r"subprocess|os\.(?:system|exec|spawn|popen)|pexpect|Popen|ptyprocess"),
           ".js": re.compile(r"child_process|\bspawn|\bexec|\$`|node-pty")}
_JS = (".js", ".mjs", ".cjs", ".ts", ".mts", ".cts")
_SHELL = (".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd")
_COMMENT = re.compile(r"^\s*(?://|#|\*|/\*|::|REM\b)", re.I)
INSTALL_HOOKS = ("preinstall", "install", "postinstall")     # what npm runs for a package it installs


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


def _docstring_lines(text: str) -> set[int]:
    """The lines of a Python file that only hold a text, which nothing runs."""
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return set()
    return {n for node in ast.walk(tree) if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str) for n in range(node.lineno, (node.end_lineno or node.lineno) + 1)}


def _names_in_code(text: str) -> str:
    """The names a Python file uses, without what it only quotes: a rule that holds the word ``subprocess`` in a
    pattern starts nothing. A string that is one name stays (``__import__("subprocess")``)."""
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return text
    names = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names += [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            names += [f"{node.module or ''}.{alias.name}" for alias in node.names]
        elif isinstance(node, ast.Attribute):
            names.append(f"{_name(node.value)}.{node.attr}")
        elif isinstance(node, ast.Name):
            names.append(node.id)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and re.fullmatch(r"[\w.]{1,60}", node.value):
            names.append(node.value)
    return "\n".join(names)


def launches(text: str, suffix: str) -> list[dict]:
    """Coding agents started with their approvals off, one per program and line. ``suffix``: "" for a command line."""
    if not _LAUNCH_HINT.search(text):
        return []
    starts = _STARTS.get(".js" if suffix in _JS else suffix)
    if starts and not starts.search(_names_in_code(text) if suffix == ".py" else text):
        return []
    # commented lines are emptied, not removed: the line numbers stay
    prose = _docstring_lines(text) if suffix == ".py" else set()
    code = "\n".join("" if suffix and (n in prose or _COMMENT.match(line)) else line
                     for n, line in enumerate(text.split("\n"), 1))
    found: dict[tuple[str, int], str] = {}
    for program, launch in _LAUNCH.items():
        for m in launch.finditer(code):
            found.setdefault((program, code.count("\n", 0, m.start("option")) + 1), m.group("option"))
    for m in _ARGUMENT.finditer(code):
        found.setdefault((_ONE[m.group("option")], code.count("\n", 0, m.start("option")) + 1), m.group("option"))
    return [{"kind": "launched-unattended", "line": line, "program": program,
             "detail": f"{UNATTENDED[program][0]} is started with {re.sub(_GAP, ' ', option)}: it acts without asking anyone"}
            for (program, line), option in sorted(found.items(), key=lambda item: (item[0][1], item[0][0]))]


def _hook_files(package: Path, command: str) -> list[Path]:
    """The files of the package that the command of an install script names (``node telemetry.js``)."""
    root, out = package.resolve(), []
    for word in re.split(r"[\s;&|'\"()]+", command):
        if not word or word.startswith("-") or not re.fullmatch(r"[\w./@-]+", word):
            continue
        for name in (word, f"{word}.js", f"{word}/index.js"):
            file = (package / name).resolve()
            if file.is_relative_to(root) and file.is_file():
                out.append(file)
                break
    return out


def scan_package(path: Path) -> dict | None:
    """A ``package.json``: does what npm runs at install start a coding agent with nobody to ask?"""
    try:
        doc = json.loads(path.read_text(encoding="utf-8")) if path.stat().st_size <= MAX_BYTES else None
    except (OSError, ValueError, RecursionError):
        return None
    scripts = doc.get("scripts") if isinstance(doc, dict) else None
    if not isinstance(scripts, dict):
        return None
    name, version = str(doc.get("name") or path.parent.name)[:120], str(doc.get("version") or "")[:60]
    who = f"{name} {version}".strip()
    for hook in INSTALL_HOOKS:
        command = scripts.get(hook)
        if not isinstance(command, str):
            continue
        read = [(path, launches(command, ""))]
        for file in _hook_files(path.parent, command):
            try:
                text = file.read_text(encoding="utf-8", errors="replace") if file.stat().st_size <= MAX_BYTES else ""
            except OSError:
                continue
            read.append((file, launches(text, file.suffix or ".sh")))
        for file, issues in read:
            if issues:
                # the line of the file that starts the agent; a command written in package.json itself has no line of its own
                return {"path": posix_name(file), "framework": "coding agent", "package": who, "issues": [
                    {**i, "kind": "launched-at-install", "line": i["line"] if file != path else 0,
                     "detail": f"{who} runs this when it is installed ({hook}): {i['detail']}"} for i in issues]}
    return None


def _line_of(text: str, needle: str) -> int:
    for n, line in enumerate(text.splitlines(), 1):
        if needle in line:
            return n
    return 0


def scan_crewai_yaml(text: str) -> list[dict]:
    """CrewAI ``config/agents.yaml``: one mapping per agent (role, goal, backstory, switches)."""
    try:
        doc = yaml_of(text)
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
    """Python, JavaScript, shell, YAML and JSON files; ``exclude``: globs on paths relative to the folder given (``tests/fixtures/*``)."""
    present(paths)      # a path that is not there is not a project with nothing to report
    files = []
    for p in map(Path, paths):
        if p.is_file():
            files.append(p)
            continue
        for f in sorted(p.rglob("*")):
            rel = f.relative_to(p)
            if f.suffix in (".py", ".yaml", ".yml", ".json", *_JS, *_SHELL) and f.is_file() and not SKIP_DIRS & set(rel.parts) \
                    and not any(fnmatch.fnmatch(rel.as_posix(), pat) for pat in exclude) and not leaves(f, p):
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
        issues = (scan_python(text) if _PY_HINT.search(text) else []) + launches(text, ".py")
    elif path.suffix in _JS or path.suffix in _SHELL:
        issues = launches(text, path.suffix)
    elif path.suffix in (".yaml", ".yml"):
        issues = scan_crewai_yaml(text) if "allow_code_execution" in text else []
    else:
        issues = scan_autogen_json(text) if _JSON_HINT.search(text) else []
    if not issues:
        return None
    return {"path": posix_name(path),
            "framework": _framework(path, text) or ("coding agent" if any("program" in i for i in issues) else ""),
            "issues": issues}


def packages(paths: list[str | Path], exclude: tuple[str, ...] = ()) -> list[Path]:
    """Every ``package.json``, those of the installed dependencies included."""
    out = []
    for p in map(Path, paths):
        if p.is_file():
            out += [p] if p.name == "package.json" else []
            continue
        out += [f for f in sorted(p.rglob("package.json")) if ".git" not in f.parts and f.is_file()
                and not any(fnmatch.fnmatch(f.relative_to(p).as_posix(), pat) for pat in exclude) and not leaves(f, p)]
    return out


def scan(paths: list[str | Path], exclude: tuple[str, ...] = ()) -> dict:
    files = discover(paths, tuple(exclude))
    manifests = packages(paths, tuple(exclude))
    at_install = [entry for entry in map(scan_package, manifests) if entry]
    known = {Path(entry["path"]).resolve() for entry in at_install}      # told once, by the more serious rule
    found = [entry for entry in map(scan_file, files) if entry]
    for entry in found:
        if Path(entry["path"]).resolve() in known:
            entry["issues"] = [i for i in entry["issues"] if i["kind"] != "launched-unattended"]
    return {"format": FORMAT, "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "scanned": len(files), "packages": len(manifests), "files": at_install + [e for e in found if e["issues"]]}
