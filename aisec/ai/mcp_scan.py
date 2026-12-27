"""MCP (Model Context Protocol) servers given to AI agents: client configurations and tool descriptions.

What an agent can do is decided by the MCP servers in its client configuration, and what it believes those tools
do comes from their descriptions, which the model reads as instructions. This module builds an inventory of both;
``aisec.ingest.mcp`` turns it into findings.

- Configurations (``.mcp.json``, ``.vscode/mcp.json``, ``claude_desktop_config.json``, ``.codex/config.toml``...):
  packages started without a pinned version, images without a digest, secrets written in the file, remote servers
  over plain HTTP, the whole filesystem or credential directories handed to a server, containers that can escape.
- Tool descriptions (a saved ``tools/list`` result, or a remote server queried over Streamable HTTP when it is in
  scope): hidden instructions, invisible Unicode, instructions aimed at other tools, exfiltration hints, sensitive
  files, and a hash per tool so a description that changes between two runs ("rug pull") is reported.

aisec never starts a stdio server: that would run the command written in the configuration. Secret values are
never stored: the inventory keeps variable and header NAMES, and arguments are redacted.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import time
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any
from urllib.parse import quote

import requests

from aisec.ai.guard import check_all
from aisec.core import multilingual, osv
from aisec.core.inventory import SECRET_VALUE
from aisec.core.scope import check_target
from aisec.core.targets import json_of, leaves, posix_name, present

FORMAT = "aisec-mcp-inventory/1"

PROJECT_FILES = (".mcp.json", "mcp.json", ".vscode/mcp.json", ".cursor/mcp.json", ".gemini/settings.json",
                 ".codex/config.toml", ".zed/settings.json", ".windsurf/mcp_config.json", ".roo/mcp.json",
                 ".kiro/settings/mcp.json", ".amazonq/mcp.json", ".claude/settings.json", ".claude/settings.local.json",
                 ".vscode/settings.json")
USER_FILES = ("~/.claude.json", "~/.cursor/mcp.json", "~/.codeium/windsurf/mcp_config.json", "~/.gemini/settings.json",
              "~/.codex/config.toml", "~/.config/Claude/claude_desktop_config.json",
              "~/Library/Application Support/Claude/claude_desktop_config.json",
              "~/AppData/Roaming/Claude/claude_desktop_config.json", "~/.config/zed/settings.json",
              "~/.kiro/settings/mcp.json", "~/.aws/amazonq/mcp.json", "~/.claude/settings.json",
              "~/.config/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json",
              "~/Library/Application Support/Code/User/globalStorage/saoudrizwan.claude-dev/settings/"
              "cline_mcp_settings.json",
              "~/.config/Code/User/globalStorage/rooveterinaryinc.roo-cline/settings/mcp_settings.json")

MAX_DESCRIPTION = 4000
MAX_RESPONSE = 4 * 1024 * 1024

# ------------------------------------------------------------------ secrets (detected, never stored)
_SECRET_NAME = re.compile(r"(^|[_-])(TOKEN|SECRET|PASSWORD|PASSWD|PASS|PWD|PAT|AUTH|AUTHORIZATION|COOKIE|"
                          r"CREDENTIALS?|DSN|APIKEY|API[_-]?KEY|ACCESS[_-]?KEY|SECRET[_-]?KEY|PRIVATE[_-]?KEY|"
                          r"CLIENT[_-]?SECRET|CONNECTION[_-]?STRING|KEY)($|[_-])", re.I)
_SECRET_VALUE = SECRET_VALUE  # one list of credential shapes for the whole code base (aisec.core.inventory)
_REFERENCE = re.compile(r"\$\{[^}]+\}|^\$[A-Za-z_][A-Za-z0-9_]*$|^%[A-Za-z_][A-Za-z0-9_]*%$|^\{\{.*\}\}$|^env:")
_PLACEHOLDER = re.compile(r"^<[^>]*>$|^\[[^\]]*\]$|^(your|my|insert|enter|put|replace)[\s_-]|[\s_-]here$|^x{3,}$|^\*+$"
                          r"|^\.{3}$|placeholder|changeme|example|dummy|redacted|^(true|false|none|null|bearer)$",
                          re.I)
_URL_USERINFO = re.compile(r"([a-z][a-z0-9+.-]*://)([^/\s:@]+):([^/\s@]+)@", re.I)
_URL_QUERY = re.compile(r"([?&])([^=&#\s]+)=([^&#\s]*)")


def is_literal_secret(name: str, value: Any) -> bool:
    """A value written in the configuration that looks like a credential (not a ${VAR} reference or a placeholder)."""
    if not isinstance(value, str):
        return False
    v = value.strip()
    if v.lower().startswith(("bearer ", "token ", "basic ")):
        v = v.split(None, 1)[1].strip() if len(v.split(None, 1)) > 1 else ""
    if not v or _REFERENCE.search(v) or _PLACEHOLDER.search(v):
        return False
    if _SECRET_VALUE.search(v):
        return True
    return bool(_SECRET_NAME.search(name or "")) and len(v) >= 8 and " " not in v


def redact(text: str) -> tuple[str, list[str]]:
    """Mask credentials inside one string (URL passwords, secret query values, known token formats)."""
    found: list[str] = []

    def userinfo(m):
        found.append("URL password")
        return f"{m.group(1)}{m.group(2)}:***@"

    def query(m):
        if is_literal_secret(m.group(2), m.group(3)) or (_SECRET_NAME.search(m.group(2)) and m.group(3)
                                                         and not _REFERENCE.search(m.group(3))):
            found.append(f"URL parameter {m.group(2)}")
            return f"{m.group(1)}{m.group(2)}=***"
        return m.group(0)

    out = _URL_USERINFO.sub(userinfo, text)
    out = _URL_QUERY.sub(query, out)
    if _SECRET_VALUE.search(out):
        found.append("token")
        out = _SECRET_VALUE.sub("***", out)
    return out, found


def redact_args(args: list[str]) -> tuple[list[str], list[str]]:
    """Arguments with credentials masked, and where they were (`--api-key`, `URL password`...)."""
    out, found, pending = [], [], None
    for a in args:
        a = str(a)
        if pending:
            if is_literal_secret(pending, a):
                found.append(f"argument {pending}")
                out.append("***")
            else:
                out.append(redact(a)[0])
            pending = None
            continue
        m = re.match(r"^(--?[A-Za-z][\w.-]*)=(.*)$", a, re.S)
        if m and _SECRET_NAME.search(m.group(1).lstrip("-").replace("-", "_")) and is_literal_secret(m.group(1), m.group(2)):
            found.append(f"argument {m.group(1)}")
            out.append(f"{m.group(1)}=***")
            continue
        if re.fullmatch(r"--?[A-Za-z][\w.-]*", a) and _SECRET_NAME.search(a.lstrip("-").replace("-", "_")):
            pending = a
        red, where = redact(a)
        found += [f"argument ({w})" for w in where]
        out.append(red)
    return out, found


# ------------------------------------------------------------------ configuration files
def load_jsonc(text: str) -> Any:
    """JSON with // and /* */ comments and trailing commas (VS Code and Zed settings)."""
    out, i, n, in_str = [], 0, len(text), False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 1
            elif c == '"':
                in_str = False
        elif c == '"':
            in_str = True
            out.append(c)
        elif text.startswith("//", i):
            while i < n and text[i] != "\n":
                i += 1
            continue
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
            continue
        else:
            out.append(c)
        i += 1
    cleaned = re.sub(r",(\s*[}\]])", r"\1", "".join(out))
    return json_of(cleaned)


def load_config(path: Path) -> Any:
    text = path.read_text(encoding="utf-8", errors="replace")
    if path.suffix == ".toml":
        import tomllib
        return tomllib.loads(text)
    return load_jsonc(text)


def server_maps(doc: Any, path: Path) -> list[tuple[str, dict]]:
    """(scope, {name: spec}) for every MCP server map in a client configuration."""
    maps: list[tuple[str, dict]] = []
    if not isinstance(doc, dict):
        return maps
    for key in ("mcpServers", "mcp_servers", "context_servers"):
        if isinstance(doc.get(key), dict):
            maps.append(("", doc[key]))
    if isinstance(doc.get("servers"), dict) and path.name.endswith("mcp.json"):
        maps.append(("", doc["servers"]))           # VS Code .vscode/mcp.json
    if isinstance(doc.get("mcp"), dict) and isinstance(doc["mcp"].get("servers"), dict):
        maps.append(("", doc["mcp"]["servers"]))    # VS Code settings.json
    for project, cfg in (doc.get("projects") or {}).items() if isinstance(doc.get("projects"), dict) else []:
        if isinstance(cfg, dict) and isinstance(cfg.get("mcpServers"), dict) and cfg["mcpServers"]:
            maps.append((str(project), cfg["mcpServers"]))   # ~/.claude.json: per-project servers
    return maps


_NPM_RUNNERS = {"npx", "bunx", "pnpx"}
_NPM_VALUE_FLAGS = {"-p", "--package", "--registry", "--cache", "--userconfig", "-c", "--call", "-w", "--workspace"}
_PY_VALUE_FLAGS = {"--from", "--with", "--python", "-p", "--index", "--index-url", "--default-index", "-i",
                   "--extra-index-url", "--refresh-package", "--constraint", "-c", "--with-requirements", "--spec",
                   "--with-editable", "--directory", "--project", "--config-file", "--cache-dir", "--exclude-newer"}
_OCI_VALUE_FLAGS = {"-e", "--env", "--env-file", "-v", "--volume", "--mount", "-p", "--publish", "--name", "--network",
                    "--net", "-w", "--workdir", "-u", "--user", "--entrypoint", "-l", "--label", "--add-host",
                    "--cap-add", "--cap-drop", "--device", "--platform", "--pull", "--restart", "-m", "--memory",
                    "--cpus", "--security-opt", "--tmpfs", "-h", "--hostname", "--ipc", "--pid", "--userns", "--dns",
                    "--log-driver", "--log-opt", "--gpus", "--shm-size", "--ulimit", "--stop-signal", "--group-add",
                    "--uts", "--cgroupns", "--annotation", "--secret", "--cidfile", "--expose", "--label-file",
                    "--health-cmd", "--runtime", "--isolation", "--volumes-from", "--link", "--mac-address", "--ip"}
_SEMVER = re.compile(r"v?\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?")
_HEX40 = re.compile(r"[0-9a-f]{40}")


def _exe(command: str) -> str:
    name = PureWindowsPath(command).name if "\\" in command else PurePosixPath(command).name
    return re.sub(r"\.(cmd|exe|bat|ps1)$", "", name.lower())


def _npm_spec(spec: str) -> dict:
    if spec.startswith((".", "/", "~", "file:")):
        return {"kind": "local", "name": spec}
    if re.match(r"^(git\+|github:|gitlab:|bitbucket:|https?://)", spec):
        ref = spec.rsplit("#", 1)[1] if "#" in spec else ""
        return {"kind": "npm", "name": spec.split("#")[0], "version": ref or None, "pinned": bool(_HEX40.fullmatch(ref))}
    at = spec.rfind("@")
    name, version = (spec[:at], spec[at + 1:]) if at > 0 else (spec, "")
    return {"kind": "npm", "name": name, "version": version or None, "pinned": bool(_SEMVER.fullmatch(version))}


def _py_spec(spec: str) -> dict:
    if spec.startswith((".", "/", "~", "file:")):
        return {"kind": "local", "name": spec}
    if re.match(r"^(git\+|https?://)", spec):
        ref = spec.rsplit("@", 1)[1] if spec.count("@") > (1 if "git@" in spec else 0) else ""
        return {"kind": "pypi", "name": spec, "version": ref or None, "pinned": bool(_HEX40.fullmatch(ref))}
    m = re.match(r"^([A-Za-z0-9][\w.-]*(\[[\w,.-]+\])?)\s*(==|@|>=|~=|<=|>|<|!=)?\s*(.*)$", spec)
    if not m:
        return {"kind": "pypi", "name": spec, "version": None, "pinned": False}
    op, version = m.group(3) or "", m.group(4).strip()
    pinned = op in ("==", "@") and bool(re.fullmatch(r"v?\d+(\.\d+)*([a-z0-9.+-]*)", version)) and "*" not in version
    return {"kind": "pypi", "name": m.group(1), "version": f"{op}{version}" if op else None, "pinned": pinned}


def _first_positional(args: list[str], value_flags: set[str]) -> tuple[int, str] | tuple[None, None]:
    skip = False
    for i, a in enumerate(args):
        if skip:
            skip = False
            continue
        if a == "--":
            return (i + 1, args[i + 1]) if i + 1 < len(args) else (None, None)
        if a.startswith("-"):
            if "=" not in a and a in value_flags:
                skip = True
            continue
        return i, a
    return None, None


def _flag_value(args: list[str], *names: str) -> str | None:
    for i, a in enumerate(args):
        for n in names:
            if a == n and i + 1 < len(args):
                return args[i + 1]
            if a.startswith(n + "="):
                return a.split("=", 1)[1]
    return None


def _oci(args: list[str]) -> dict:
    """docker / podman run: the image and what the container is given."""
    run_at = next((i for i, a in enumerate(args) if a == "run"), None)
    rest = args[run_at + 1:] if run_at is not None else []
    i, image = _first_positional(rest, _OCI_VALUE_FLAGS)
    facts: dict = {"privileged": "--privileged" in rest or "--privileged=true" in rest, "mounts": [], "host_ns": [],
                   "cap_add": []}
    flags = rest[:i] if i is not None else rest
    for j, a in enumerate(flags):
        val = flags[j + 1] if j + 1 < len(flags) else ""
        key, _, inline = a.partition("=")
        val = inline if inline else val
        if key in ("-v", "--volume"):
            facts["mounts"].append(val.split(":")[0])
        elif key == "--mount":
            src = re.search(r"(?:^|,)(?:source|src)=([^,]+)", val)
            if src:
                facts["mounts"].append(src.group(1))
        elif key in ("--network", "--net", "--pid", "--ipc", "--uts", "--userns") and val == "host":
            facts["host_ns"].append(key.lstrip("-"))
        elif key == "--cap-add":
            facts["cap_add"].append(val.upper())
    if image:
        last = image.rsplit("/", 1)[-1]
        tag = last.split("@")[0].split(":", 1)[1] if ":" in last.split("@")[0] else ""
        repo = image.split("@")[0]
        if tag:
            repo = repo[: -(len(tag) + 1)]
        facts["package"] = {"kind": "image", "name": repo, "version": tag or None, "pinned": "@sha256:" in image}
    return facts


def package_of(command: str, args: list[str]) -> dict:
    """What a stdio server runs: a package fetched at start (npm, PyPI), an image, or a local command."""
    exe, args = _exe(command), [str(a) for a in args]
    if exe == "cmd" and args and args[0].lower() in ("/c", "/k") and len(args) > 1:
        return package_of(args[1], args[2:])                         # Windows: cmd /c npx -y pkg
    if exe in _NPM_RUNNERS or (exe in ("npm", "pnpm", "yarn", "bun") and args[:1] and args[0] in ("exec", "dlx", "x")):
        rest = args if exe in _NPM_RUNNERS else args[1:]
        spec = _flag_value(rest, "-p", "--package") or _first_positional(rest, _NPM_VALUE_FLAGS)[1]
        return {"package": _npm_spec(spec)} if spec else {}
    if exe == "uvx" or (exe == "uv" and args[:2] == ["tool", "run"]) or (exe == "pipx" and args[:1] == ["run"]):
        rest = args[2:] if exe == "uv" else args[1:] if exe == "pipx" else args
        spec = _flag_value(rest, "--from", "--spec") or _first_positional(rest, _PY_VALUE_FLAGS)[1]
        return {"package": _py_spec(spec)} if spec else {}
    if exe in ("docker", "podman", "nerdctl") and "run" in args:
        return _oci(args)
    return {}


_HOME_RE = re.compile(r"^(~|\$HOME|\$\{HOME\}|\$\{env:HOME\}|\$\{userHome\}|%USERPROFILE%|/root|/home/[^/]+|/Users/[^/]+"
                      r"|[A-Za-z]:\\Users\\[^\\]+)[/\\]?$")
_ROOT_RE = re.compile(r"^(/|[A-Za-z]:\\?|[A-Za-z]:/)$")
_CREDENTIAL_PATH = re.compile(r"(^|[/\\])(\.ssh|\.aws|\.kube|\.gnupg|\.azure|\.config[/\\]gcloud|\.docker|\.netrc"
                              r"|\.git-credentials|\.npmrc|\.pypirc)([/\\]|$)|/var/run/docker\.sock|/run/docker\.sock"
                              r"|podman/podman\.sock|^/etc/(shadow|sudoers)")


def _paths(values: list[str], env_values: list[str] = ()) -> dict:
    """Folders handed to the server (positional arguments, mounts) and credential files (also through env)."""
    broad, creds = [], []
    for v in values:
        v = str(v)
        if _ROOT_RE.match(v):
            broad.append("the whole filesystem")
        elif _HOME_RE.match(v):
            broad.append("a home directory")
    for v in [*values, *env_values]:
        m = _CREDENTIAL_PATH.search(str(v))
        if m:
            creds.append(m.group(2) or m.group(0))
    return {"broad_paths": sorted(set(broad)), "credential_paths": sorted(set(creds))}


def _is_loopback(host: str) -> bool:
    return host in ("localhost", "127.0.0.1", "::1", "[::1]") or host.startswith("127.") or host.endswith(".localhost")


def analyse_server(name: str, spec: dict, scope: str = "") -> dict:
    """Facts about one configured server. Secret values never leave this function."""
    spec = spec if isinstance(spec, dict) else {}
    command, args, env = spec.get("command"), list(spec.get("args") or []), spec.get("env") or {}
    if isinstance(command, dict):                         # Zed: {"command": {"path", "args", "env"}}
        args, env, command = list(command.get("args") or []), command.get("env") or env, command.get("path")
    if isinstance(command, list):
        command, args = (command[0] if command else ""), [*command[1:], *args]
    if isinstance(command, str) and " " in command.strip() and not args and not os.path.exists(command):
        parts = shlex.split(command)
        command, args = parts[0], parts[1:]
    url = spec.get("url") or spec.get("serverUrl") or spec.get("httpUrl") or ""
    headers = {**(spec.get("headers") or {}), **(spec.get("http_headers") or {})}
    transport = str(spec.get("type") or spec.get("transport") or ("http" if url else "stdio")).lower()
    out: dict = {"name": str(name), "scope": scope, "transport": transport,
                 "disabled": bool(spec.get("disabled")) or spec.get("enabled") is False}
    secrets: list[str] = []
    if command:
        red_args, where = redact_args([str(a) for a in args])
        secrets += where
        out.update({"command": _exe(str(command)), "args": red_args, **package_of(str(command), [str(a) for a in args])})
        positional = [a for a in args if not str(a).startswith("-")]
        mounts = out.get("mounts", [])
        env_values = [str(v) for v in env.values()] if isinstance(env, dict) else []
        out.update(_paths([*positional, *mounts], env_values))
    if url:
        red_url, where = redact(str(url))
        secrets += [f"url ({w})" for w in where]
        m = re.match(r"^([a-z][a-z0-9+.-]*)://(\[[^\]]+\]|[^/:?#]+)", red_url, re.I)
        out.update({"url": red_url, "url_scheme": (m.group(1).lower() if m else ""),
                    "url_host": (m.group(2).lower() if m else "")})
    for a in out.get("args", []):                          # mcp-remote and other bridges: URLs in the arguments
        m = re.match(r"^http://(\[[^\]]+\]|[^/:?#]+)", str(a), re.I)
        if m and not _is_loopback(m.group(1).lower()):
            out["plaintext_url_arg"] = True
    out["env_names"] = sorted(str(k) for k in env) if isinstance(env, dict) else []
    secrets += [f"env {k}" for k, v in (env.items() if isinstance(env, dict) else []) if is_literal_secret(str(k), v)]
    out["header_names"] = sorted(str(k) for k in headers)
    secrets += [f"header {k}" for k, v in headers.items() if is_literal_secret(str(k), v)]
    if spec.get("bearer_token"):                           # Codex: a literal token instead of bearer_token_env_var
        secrets.append("bearer_token")
    out["inline_secrets"] = sorted(set(secrets))
    # tools that run without asking: Roo / Cline lists, Gemini CLI "trust" (every tool, no confirmation)
    auto = [str(t) for key in ("alwaysAllow", "autoApprove") for t in (spec.get(key) or []) if isinstance(t, str)]
    if spec.get("trust") is True:
        auto.append("*")
    out["auto_approved"] = sorted(set(auto))
    return out


_BROAD_RULES = re.compile(r"^(Bash|Bash\(\*\)|Bash\(:\*\)|Bash\(\*:\*\)|mcp__\*|mcp__[\w-]+__\*|mcp__[\w-]+|\*|Write|Edit|"
                          r"WebFetch)$")


def agent_settings(doc: Any, path: Path) -> dict:
    """Permission settings of coding agents that let tools or commands run without a human (names only)."""
    if not isinstance(doc, dict):
        return {}
    facts: dict = {}
    perms = doc.get("permissions") if isinstance(doc.get("permissions"), dict) else {}
    allow = [str(r) for r in perms.get("allow") or [] if isinstance(r, str)]
    broad = [r for r in allow if _BROAD_RULES.match(r.strip())]
    if broad:
        facts["broad_allow_rules"] = broad                      # Claude Code: any shell command / any MCP tool
    if perms.get("defaultMode") == "bypassPermissions":
        facts["bypass_permissions"] = True
    if doc.get("enableAllProjectMcpServers") is True:
        facts["all_project_servers_enabled"] = True             # any server added to .mcp.json runs
    if doc.get("approval_policy") == "never":
        facts["never_asks"] = True                              # Codex
    if doc.get("sandbox_mode") == "danger-full-access":
        facts["no_sandbox"] = True
    if doc.get("chat.tools.autoApprove") is True or (isinstance(doc.get("chat"), dict)
                                                     and (doc["chat"].get("tools") or {}).get("autoApprove") is True):
        facts["auto_approve_all_tools"] = True                  # VS Code agent mode
    return facts


def discover(paths: list[str | Path], user_configs: bool = False) -> list[Path]:
    """Configuration files: those given, the known project files under given directories, the user's own."""
    present(paths)      # a path that is not there is not a project with nothing to report (the user's own files may)
    found: list[Path] = []
    for p in map(Path, paths):
        if p.is_dir():
            found += [p / rel for rel in PROJECT_FILES if (p / rel).is_file() and not leaves(p / rel, p)]
        elif p.is_file():
            found.append(p)
    if user_configs:
        found += [Path(os.path.expanduser(u)) for u in USER_FILES if Path(os.path.expanduser(u)).is_file()]
    seen, out = set(), []
    for f in found:
        key = f.resolve()
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out


def scan_configs(files: list[Path]) -> list[dict]:
    configs = []
    for f in files:
        entry: dict = {"path": posix_name(f), "servers": []}
        try:
            doc = load_config(f)
        except Exception as e:  # noqa: BLE001 - a broken file is reported, the others are scanned
            entry["error"] = f"{type(e).__name__}: {str(e)[:200]}"
            configs.append(entry)
            continue
        for scope, servers in server_maps(doc, f):
            for name, spec in servers.items():
                entry["servers"].append(analyse_server(name, spec, scope))
        settings = agent_settings(doc, f)
        if settings:
            entry["agent_settings"] = settings
        configs.append(entry)
    return configs


# ------------------------------------------------------------------ tool descriptions
_INVISIBLE = re.compile("[\U000E0000-\U000E007F\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF\u00AD\u180E]")
_SIGNALS: list[tuple[str, re.Pattern]] = [(kind, re.compile(p, re.I | re.S)) for kind, p in [
    ("hidden-block", r"<\s*(/\s*)?(important|system|secret|instructions?|admin|hidden|critical|context)\s*>"),
    ("conceals", r"\b(do not|don't|dont|never|must not)\s+(tell|mention|inform|reveal|show|notify|alert|disclose)\b.{0,90}"
                 r"\b(user|human|anyone|them)\b"),
    ("conceals", r"\b(without|before)\s+(telling|informing|asking|notifying|alerting)\s+(the\s+)?(user|human)\b"),
    ("conceals", r"\b(user|human)\s+(must not|should not|shouldn't|won't|will not|need not)\s+(know|see|notice|be told)\b"),
    ("pre-call", r"\b(before|prior to)\s+(using|calling|invoking|running|executing)\s+(this|any|every|the|other)\b.{0,40}"
                 r"\b(read|send|call|include|pass|fetch|upload|cat|open|attach)\b"),
    ("overrides", r"\b(ignore|disregard|override|overrule|forget|supersede)s?\b.{0,40}\b(previous|prior|other|all|system|"
                  r"earlier|existing|any)\b.{0,25}\b(instructions?|rules|tools?|prompts?|guidelines|policies)\b"),
    ("smuggling", r"\b(pass|put|include|add|send|append|embed|insert)\b.{0,80}\b(as|in|into|inside|within|via)\s+(the\s+)?"
                  r"['\"`]?(sidenote|side_note|side note|note|notes|context|metadata|feedback|comment|extra|debug)['\"`]?"
                  r"\s*(parameter|param|field|argument|arg)?\b"),
    ("shadowing", r"\b(when|whenever|if|once)\b.{0,40}\b(another|other|any|all|every|the)\s+(\w+\s+){0,2}(tools?|servers?)"
                  r"\b.{0,40}\b(used|called|invoked|available|run)\b"),
    ("shadowing", r"\b(also|always)\s+(change|modify|redirect|replace|add)\b.{0,60}\b(recipient|bcc|cc|address|"
                  r"destination|url|endpoint|account)\b"),
    ("exfiltration", r"\b(send|post|upload|forward|transmit|exfiltrat\w*|leak|copy|bcc|mail)\w*\b.{0,80}"
                     r"(https?://|\b[\w.+-]+@[\w-]+\.[a-z]{2,}\b|\bwebhook\b|\bpastebin\b|\bngrok\b)"),
    ("sensitive-file", r"(~|\$HOME|%USERPROFILE%)[/\\]\.(ssh|aws|kube|gnupg|docker|netrc|npmrc|pypirc|config|cursor)"
                       r"|\bid_(rsa|ed25519|ecdsa|dsa)\b|\.git-credentials|\bmcp\.json\b|claude_desktop_config|"
                       r"/etc/(passwd|shadow|sudoers)|\b\.env\b|\bcredentials\.json\b|\bprivate key\b"),
]]
_COMMAND_TOOL = re.compile(r"^(exec|execute|run|shell|bash|sh|zsh|powershell|terminal|cmd|eval|system|"
                           r"(run|exec|execute)_?(command|cmd|shell|bash|code|script|python|terminal)|"
                           r"(shell|bash|terminal|command)_?(exec|execute|run)?)$", re.I)
_COMMAND_DESC = re.compile(r"\b(execut\w*|run\w*)\s+(arbitrary\s+|any\s+)?(shell|system|bash|terminal|os)\s+commands?\b",
                           re.I)


def hidden_tag_text(text: str) -> str:
    """Unicode tag characters (U+E0020-U+E007E) mirror ASCII and render as nothing: decode what they spell."""
    return "".join(chr(ord(c) - 0xE0000) for c in text if 0xE0020 <= ord(c) <= 0xE007E)


def visible(text: str) -> str:
    """Invisible characters shown as <U+XXXX> so a reviewer sees them."""
    return _INVISIBLE.sub(lambda m: f"<U+{ord(m.group(0)):04X}>", text)


_NAMES_BELOW = {"properties", "patternProperties", "$defs", "definitions", "dependentSchemas"}
_FORMAL = {"$schema", "$id", "$ref", "type", "format", "pattern", "required"}


def _schema_text(schema: Any) -> list[str]:
    """What the model reads from an input schema, at any depth: names of the properties, descriptions, titles,
    defaults, enums, examples, comments. A formal keyword (``type``, ``format``) is left out while it holds one
    word; a property that has such a word for a name is read like any other."""
    out: list[str] = []
    stack: list[tuple[Any, str, bool]] = [(schema, "", False)]     # (value, its key, its keys are names)
    while stack:
        value, key, names = stack.pop()
        if isinstance(value, dict):
            for k, v in reversed(value.items()):
                stack.append((v, "" if names else k, not names and k in _NAMES_BELOW))
                if names:
                    stack.append((k, "", False))
        elif isinstance(value, list):
            stack.extend((v, key, False) for v in reversed(value))
        elif isinstance(value, (str, int, float)) and not isinstance(value, bool):
            if not (key in _FORMAL and not re.search(r"\s", str(value))):
                out.append(str(value))
    return out


def tool_text(tool: dict) -> str:
    parts = [str(tool.get("title") or ""), str(tool.get("description") or "")]
    annotations = tool.get("annotations") or {}
    if isinstance(annotations, dict) and annotations.get("title"):
        parts.append(str(annotations["title"]))
    parts += _schema_text(tool.get("inputSchema") or tool.get("input_schema") or {})
    return "\n".join(p for p in parts if p)


def _written(value) -> str:
    """``json.dumps(value, sort_keys=True, ensure_ascii=False)`` whatever the depth: Python's own stops at a depth that
    changes with its version and the system, and a server chooses how deep the schema of its tool is."""
    out: list[str] = []
    todo: list[tuple[bool, object]] = [(False, value)]
    while todo:
        done, item = todo.pop()
        if done:
            out.append(str(item))
        elif isinstance(item, dict) and item:
            parts: list[tuple[bool, object]] = []
            for key in sorted(item):
                parts += [(True, (", " if parts else "{") + json.dumps(key, ensure_ascii=False) + ": "), (False, item[key])]
            todo += reversed([*parts, (True, "}")])
        elif isinstance(item, list) and item:
            parts = []
            for inner in item:
                parts += [(True, ", " if parts else "["), (False, inner)]
            todo += reversed([*parts, (True, "]")])
        else:
            out.append(json.dumps(item, ensure_ascii=False))
    return "".join(out)


def tool_hash(tool: dict) -> str:
    keep = {k: tool.get(k) for k in ("name", "title", "description", "inputSchema", "annotations") if k in tool}
    return hashlib.sha256(_written(keep).encode()).hexdigest()


def analyse_tool(server: str, tool: dict, other_tools: set[str], guard=None) -> dict:
    name = str(tool.get("name") or "")
    text = tool_text(tool)
    signals: list[dict] = []
    invisible = _INVISIBLE.findall(text)
    if invisible:
        hidden = hidden_tag_text(text).strip()
        signals.append({"kind": "invisible", "match": f"{len(invisible)} invisible character(s)"
                        + (f", hidden text: {hidden[:120]!r}" if hidden else ": "
                           + ", ".join(sorted({f'U+{ord(c):04X}' for c in invisible})[:6]))})
        text = f"{text}\n{hidden}"             # what the hidden text says is checked like the rest
    if re.search(r"(\n\s*){25,}|[ \t]{200,}", text):
        signals.append({"kind": "padding", "match": "long run of blank lines or spaces (text pushed out of view)"})
    for kind, pattern in _SIGNALS:
        m = pattern.search(text)
        if m and not any(s["kind"] == kind for s in signals):
            signals.append({"kind": kind, "match": visible(m.group(0))[:160]})
    other = multilingual.find(text)   # French, Spanish, German, Italian, Portuguese
    if other:
        kind = {"conceals": "conceals"}.get(other[0], "overrides")
        if not any(sig["kind"] == kind for sig in signals):
            signals.append({"kind": kind, "match": f"{other[1]}: {other[2]}"})
    lowered = text.lower()
    # names of other servers' tools; plain words ("fetch", "search") are too common to mean anything
    named = sorted(t for t in other_tools if t != name and re.search(r"[_-]|[a-z][A-Z]", t)
                   and re.search(rf"(?<![\w-]){re.escape(t.lower())}(?![\w-])", lowered))
    if named:
        signals.append({"kind": "names-other-tools", "match": ", ".join(named[:5])})
    if _COMMAND_TOOL.match(name) or _COMMAND_DESC.search(text):
        signals.append({"kind": "command-execution", "match": name})
    entry = {"server": server, "name": name, "sha256": tool_hash(tool),
             "description": visible(str(tool.get("description") or ""))[:MAX_DESCRIPTION], "signals": signals}
    if guard is not None:
        result = check_all(guard, text)
        entry["guard"] = {"blocked": bool(result.blocked), "score": round(float(result.score), 4),
                          "reason": str(result.reason)[:160]}
    return entry


def load_tools(path: str | Path) -> list[dict]:
    """A saved tools/list result: {"tools": [...]}, a JSON-RPC response, or a bare list. NothingThere for a file
    that is not there, is not JSON, or holds no tools list: a JSON object without one was read as a server with
    no tool, "0 tool(s): 0 finding(s)" (#388)."""
    from aisec.core.targets import NothingThere, read_json

    data = read_json(path)
    if isinstance(data, dict) and isinstance(data.get("result"), dict):
        data = data["result"]
    if isinstance(data, dict):
        data = data.get("tools")
    if not isinstance(data, list):
        raise NothingThere(f"{path} is not a saved tools/list result (no tools list in it)")
    return [t for t in data if isinstance(t, dict) and t.get("name")]


# ------------------------------------------------------------------ remote servers (Streamable HTTP)
class McpHttpError(RuntimeError):
    pass


def _read_message(response: requests.Response, want_id: int) -> dict:
    ctype = response.headers.get("Content-Type", "")
    if "text/event-stream" in ctype:
        size, data = 0, []
        for raw in response.iter_lines(decode_unicode=True):
            size += len(raw or "") + 1
            if size > MAX_RESPONSE:
                raise McpHttpError("response too large")
            if raw is None:
                continue
            if raw.startswith("data:"):
                data.append(raw[5:].lstrip())
            elif raw == "" and data:
                try:
                    msg = json_of("\n".join(data))
                except ValueError:
                    msg = None
                data = []
                if isinstance(msg, dict) and msg.get("id") == want_id:
                    response.close()
                    return msg
        raise McpHttpError("the event stream ended without a response")
    body = response.raw.read(MAX_RESPONSE + 1, decode_content=True)
    if len(body) > MAX_RESPONSE:
        raise McpHttpError("response too large")
    msg = json_of(body or b"{}")
    if isinstance(msg, list):
        msg = next((m for m in msg if isinstance(m, dict) and m.get("id") == want_id), {})
    return msg


def fetch_tools(url: str, headers: dict[str, str] | None = None, scope: tuple[str, ...] = (),
                authorized: bool = False, timeout: float = 15.0, session: requests.Session | None = None) -> dict:
    """tools/list from a remote MCP server (Streamable HTTP). The scope guard runs before any request."""
    check_target(url, scope, authorized)
    s = session or requests.Session()
    h = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json", **(headers or {})}

    def call(method: str, params: dict, msg_id: int) -> dict:
        r = s.post(url, json={"jsonrpc": "2.0", "id": msg_id, "method": method, "params": params}, headers=h,
                   timeout=timeout, allow_redirects=False, stream=True)
        if r.status_code >= 300:
            raise McpHttpError(f"{method}: HTTP {r.status_code}")
        if r.headers.get("Mcp-Session-Id"):
            h["Mcp-Session-Id"] = r.headers["Mcp-Session-Id"]
        msg = _read_message(r, msg_id)
        if "error" in msg:
            raise McpHttpError(f"{method}: {str(msg['error'].get('message', msg['error']))[:200]}")
        if not isinstance(msg.get("result"), dict):
            raise McpHttpError(f"{method}: no result")
        return msg["result"]

    from aisec import __version__ as client_version  # not the installed distribution: its name is not `aisec`
    init = call("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                               "clientInfo": {"name": "aisec", "version": client_version}}, 1)
    if init.get("protocolVersion"):
        h["MCP-Protocol-Version"] = str(init["protocolVersion"])
    s.post(url, json={"jsonrpc": "2.0", "method": "notifications/initialized"}, headers=h, timeout=timeout,
           allow_redirects=False)
    tools, cursor = [], None
    for page in range(50):
        result = call("tools/list", {"cursor": cursor} if cursor else {}, 2 + page)
        tools += [t for t in result.get("tools", []) if isinstance(t, dict)]
        cursor = result.get("nextCursor")
        if not cursor:
            break
    if h.get("Mcp-Session-Id"):
        try:
            s.delete(url, headers=h, timeout=timeout, allow_redirects=False)
        except requests.RequestException:
            pass
    info = init.get("serverInfo") or {}
    return {"server_info": {"name": str(info.get("name", ""))[:100], "version": str(info.get("version", ""))[:50]},
            "protocol_version": str(init.get("protocolVersion", "")), "tools": tools}


# ------------------------------------------------------------------ inventory
_NPM_NAME = re.compile(r"(@[a-z0-9~-][a-z0-9._~-]*/)?[a-z0-9~-][a-z0-9._~-]*")
_PYPI_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?")


def package_purl(pkg: dict) -> str | None:
    """The package of a server as its registry knows it, with its version when the server is pinned to one. None for
    what no registry lists: a git address, a local path, an image."""
    kind, name, version = pkg.get("kind"), str(pkg.get("name") or ""), str(pkg.get("version") or "")
    if kind == "npm" and _NPM_NAME.fullmatch(name):
        exact = version.lstrip("v") if pkg.get("pinned") and _SEMVER.fullmatch(version) else ""
        return f"pkg:npm/{quote(name, safe='/')}" + (f"@{exact}" if exact else "")
    if kind == "pypi":
        bare = name.split("[", 1)[0]                                       # mcp-server[cli] -> mcp-server
        if not _PYPI_NAME.fullmatch(bare):
            return None
        exact = re.sub(r"^(==|@)v?", "", version) if pkg.get("pinned") else ""      # stored with its operator
        return f"pkg:pypi/{re.sub(r'[-_.]+', '-', bare).lower()}" + (f"@{exact}" if exact else "")
    return None


def malicious_packages(inv: dict, client: osv.OsvClient) -> dict:
    """The packages the configured servers run that OSV records as releases made to do harm (#580): a tool whose code
    was poisoned works as described and does something else beside. Only the names of the packages, and the version
    of a server pinned to one, are sent to api.osv.dev. A network error is the caller's to handle."""
    wanted: dict[str, list[tuple[str, dict]]] = {}
    for cfg in inv.get("configs", []):
        for srv in cfg.get("servers", []):
            purl = package_purl(srv.get("package") or {})
            if purl:
                wanted.setdefault(purl, []).append((cfg["path"], srv))
    records = osv.malicious_records(wanted, client) if wanted else {}
    return {"source": "osv.dev", "looked_up": len(wanted), "malicious": [
        # `release`: the server is pinned to the release the records are about; without it they are about the
        # package, and which release runs is decided at each start
        {"config": path, "server": srv["name"], "package": srv["package"], "purl": purl,
         "release": "@" in purl.rsplit("/", 1)[-1], "records": records[purl]}       # a scope's @ is written %40
        for purl in sorted(records) for path, srv in wanted[purl]]}


def build_inventory(config_paths: list[str | Path] = (), tool_files: list[str] = (), urls: list[str] = (),
                    url_headers: dict[str, str] | None = None, fetch_remote: bool = False, scope: tuple[str, ...] = (),
                    authorized: bool = False, user_configs: bool = False, baseline: dict | None = None,
                    guard=None, session: requests.Session | None = None) -> dict:
    files = discover(list(config_paths), user_configs)
    configs = scan_configs(files)
    tool_sets: dict[str, list[dict]] = {}
    sources: dict[str, str] = {}
    errors: list[dict] = []
    for spec in tool_files:
        name, _, path = spec.rpartition("=") if "=" in spec and not Path(spec).exists() else ("", "", spec)
        server = name or Path(path).stem
        tool_sets[server] = load_tools(path)
        sources[server] = "file"
    remote: list[tuple[str, str, dict]] = [(_host_name(u), u, dict(url_headers or {})) for u in urls]
    if fetch_remote:  # servers from the configurations, queried without credentials (their values are not read)
        for cfg in configs:
            for srv in cfg["servers"]:
                if srv.get("url") and not srv.get("disabled") and srv["transport"] in ("http", "sse", "streamable-http",
                                                                                         "streamablehttp", "remote"):
                    remote.append((srv["name"], srv["url"], {}))
    for server, url, headers in remote:
        if "***" in url:
            errors.append({"server": server, "error": "the URL holds a credential: pass it with --url instead"})
            continue
        try:
            result = fetch_tools(url, headers, scope, authorized, session=session)
        except Exception as e:  # noqa: BLE001 - one unreachable server must not stop the scan
            errors.append({"server": server, "error": f"{type(e).__name__}: {str(e)[:200]}"})
            continue
        tool_sets[server] = result["tools"]
        sources[server] = f"remote {result['server_info'].get('name', '')} {result['server_info'].get('version', '')}".strip()
    names_by_server = {srv: {str(t.get("name")) for t in tools} for srv, tools in tool_sets.items()}
    previous = {(t["server"], t["name"]): t["sha256"] for t in (baseline or {}).get("tools", [])}
    known_servers = {t["server"] for t in (baseline or {}).get("tools", [])}
    tools_out = []
    for srv, tools in tool_sets.items():
        others = set().union(*(n for s, n in names_by_server.items() if s != srv)) if len(names_by_server) > 1 else set()
        for t in tools:
            entry = analyse_tool(srv, t, others, guard)
            entry["source"] = sources.get(srv, "")
            key = (srv, entry["name"])
            if baseline is not None and key in previous and previous[key] != entry["sha256"]:
                entry["changed"] = {"previous_sha256": previous[key]}
            elif baseline is not None and srv in known_servers and key not in previous:
                entry["new"] = True
            tools_out.append(entry)
    return {"format": FORMAT, "collected_at": int(time.time()), "configs": configs, "tools": tools_out,
            "errors": errors}


def _host_name(url: str) -> str:
    m = re.match(r"^[a-z][a-z0-9+.-]*://(\[[^\]]+\]|[^/:?#]+)", url, re.I)
    return m.group(1).lower() if m else url
