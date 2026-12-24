"""MCP inventory (``aisec scan mcp``) -> findings: risky server configurations and poisoned tool descriptions."""
from __future__ import annotations

import json
import re
from typing import Any

from aisec.ai.mcp_gateway import POISONING
from aisec.ai.mcp_scan import FORMAT, _is_loopback
from aisec.core.models import Finding, Severity

# signals that only make sense as an attack on the model (a benign tool has no reason to carry them)
STRONG = POISONING
_ESCAPE_CAPS = {"SYS_ADMIN", "CAP_SYS_ADMIN", "ALL", "SYS_PTRACE", "CAP_SYS_PTRACE", "SYS_MODULE", "CAP_SYS_MODULE",
                "NET_ADMIN", "CAP_NET_ADMIN", "DAC_READ_SEARCH", "CAP_DAC_READ_SEARCH"}


def detect(data: Any) -> bool:
    return isinstance(data, dict) and data.get("format") == FORMAT


_WRITES = re.compile(r"(write|delete|remove|send|exec|run|create|update|push|merge|deploy|post|transfer|pay|kill|drop|"
                     r"shell|command|commit|upload|move|rename|edit|apply|install|terminal|bash|script|eval)", re.I)
_SHELL_RULE = re.compile(r"^(Bash|Bash\(.*\*.*\)|\*)$")


def _agent_findings(cfg: dict) -> list[Finding]:
    """Coding-agent settings that let tools or commands run with no human in the loop."""
    a, out = cfg.get("agent_settings") or {}, []

    def add(rule, sev, title, text, evidence=None):
        out.append(Finding(source="mcp", rule_id=rule, title=title, severity=sev, resource=f"agent-settings:{cfg['path']}",
                           location=cfg["path"], category="llm", description=text, cloud="", tags=["ai-agent"],
                           evidence=json.dumps(evidence) if evidence is not None else ""))

    rules = a.get("broad_allow_rules") or []
    shell = [r for r in rules if _SHELL_RULE.match(r)]
    mcp_all = [r for r in rules if r.startswith("mcp__")]
    other = [r for r in rules if r not in shell and r not in mcp_all]
    if shell:
        add("agent-shell-auto-approved", Severity.HIGH, f"Any shell command runs without asking ({cfg['path']})",
            f"Permission rules {', '.join(shell)}: one prompt injection (a README, an issue, a web page) is enough to run "
            "commands on this machine. Allow specific commands only (Bash(npm test), Bash(git status)).", shell)
    if mcp_all:
        add("agent-mcp-auto-approved", Severity.MEDIUM, f"Whole MCP servers run without asking ({cfg['path']})",
            f"{', '.join(mcp_all)}: every tool of these servers, including ones added later, runs without a "
            "confirmation. Allow the read-only tools by name.", mcp_all)
    if other:
        add("agent-tool-auto-approved", Severity.LOW, f"File or web tools run without asking ({cfg['path']})",
            f"{', '.join(other)}: an injected instruction can write files or send data out through a URL without a "
            "confirmation.", other)
    if a.get("bypass_permissions"):
        add("agent-permissions-bypassed", Severity.HIGH, f"Agent permissions bypassed by default ({cfg['path']})",
            "defaultMode bypassPermissions: every tool and command runs without asking. Keep it for throwaway "
            "sandboxes, never in a project file others check out.")
    if a.get("never_asks"):
        add("agent-never-asks", Severity.HIGH if a.get("no_sandbox") else Severity.MEDIUM,
            f"Agent never asks for approval ({cfg['path']})",
            "approval_policy never" + (" with sandbox_mode danger-full-access: commands run unconfined and unconfirmed."
                                       if a.get("no_sandbox") else ": commands run without confirmation (sandboxed)."))
    elif a.get("no_sandbox"):
        add("agent-no-sandbox", Severity.MEDIUM, f"Agent runs without a sandbox ({cfg['path']})",
            "sandbox_mode danger-full-access: commands the agent runs can reach the whole machine and network.")
    if a.get("auto_approve_all_tools"):
        add("agent-auto-approve-all", Severity.HIGH, f"Every agent tool is auto-approved ({cfg['path']})",
            "chat.tools.autoApprove: tools, terminal commands included, run with no confirmation.")
    if a.get("all_project_servers_enabled"):
        add("agent-project-servers-auto-enabled", Severity.MEDIUM, f"Project MCP servers start without review "
            f"({cfg['path']})", "enableAllProjectMcpServers: a server added to the project's .mcp.json (by a pull "
            "request, a dependency) starts with the agent's access without being approved.")
    return out


def _server_findings(cfg: dict, srv: dict, poisoned: dict | None = None) -> list[Finding]:
    out: list[Finding] = []
    where = cfg["path"] + (f" (project {srv['scope']})" if srv.get("scope") else "")
    res = f"mcp-server:{srv['name']}"

    def add(rule: str, sev: Severity, title: str, description: str, category: str, evidence: Any = None) -> None:
        out.append(Finding(source="mcp", rule_id=rule, title=title, severity=sev, resource=res, location=where,
                           category=category, description=description, cloud="", tags=["mcp", "ai-agent"],
                           evidence=json.dumps(evidence) if evidence is not None else ""))

    if srv.get("inline_secrets"):
        add("mcp-inline-secret", Severity.HIGH, f"Credential written in the MCP configuration ({srv['name']})",
            f"{', '.join(srv['inline_secrets'])} hold a literal credential in {cfg['path']}. Anyone who can read the "
            "file (a repository, a backup, another tool) gets it: rotate it and reference an environment variable "
            "or an input prompt (${env:NAME}, ${input:id}) instead. The value is not stored by aisec.",
            "secrets", {"where": srv["inline_secrets"]})
    if srv.get("disabled"):
        return out
    auto = srv.get("auto_approved") or []
    if auto:
        bad = sorted(t for t in auto if t in (poisoned or {}).get(srv["name"], set()))
        risky = [t for t in auto if t == "*" or _WRITES.search(t)]
        if bad:
            add("mcp-auto-approved-tools", Severity.CRITICAL, f"Poisoned MCP tools run without asking ({srv['name']})",
                f"{', '.join(bad)} carry instructions aimed at the model and are auto-approved: nothing stops them. "
                "Remove them from the auto-approve list and disable the server.", "llm", {"tools": auto})
        elif "*" in auto:
            add("mcp-auto-approved-tools", Severity.HIGH, f"Every tool of MCP server {srv['name']} runs without asking",
                "The server is trusted (no confirmation for any tool): a poisoned or injected call goes through. "
                "Auto-approve read-only tools by name instead.", "llm", {"tools": auto})
        elif risky:
            add("mcp-auto-approved-tools", Severity.MEDIUM, f"MCP tools that change things run without asking "
                f"({srv['name']}: {', '.join(risky[:5])})",
                "Tools that write, send, delete or execute are auto-approved: an injected instruction runs them with "
                "no human in the loop. Keep auto-approval for read-only tools.", "llm", {"tools": auto})
    pkg = srv.get("package") or {}
    if pkg.get("kind") in ("npm", "pypi") and not pkg.get("pinned"):
        runner = srv.get("command", "")
        add("mcp-unpinned-package", Severity.MEDIUM, f"MCP server {srv['name']} runs an unpinned package "
            f"({pkg['name']}{'@' + pkg['version'] if pkg.get('version') else ''})",
            f"`{runner}` downloads whatever release is current each time the agent starts. A hijacked or "
            "typosquatted release then runs with the agent's access to files, tokens and tools. Pin an exact "
            "version (npx pkg@1.2.3, uvx pkg==1.2.3) and update it on purpose.", "sca", pkg)
    if pkg.get("kind") == "image" and not pkg.get("pinned"):
        floating = pkg.get("version") in (None, "latest")
        add("mcp-unpinned-image", Severity.MEDIUM if floating else Severity.LOW,
            f"MCP server {srv['name']} runs an image without a digest ({pkg['name']}:{pkg.get('version') or 'latest'})",
            "The tag can be moved to another image. Pin it with @sha256:<digest>.", "container", pkg)
    insecure = srv.get("url_scheme") == "http" and not _is_loopback(srv.get("url_host", ""))
    if insecure or srv.get("plaintext_url_arg"):
        add("mcp-remote-plaintext", Severity.HIGH, f"Remote MCP server {srv['name']} over plain HTTP",
            "Tool calls, results and the authorization header cross the network unencrypted: anyone on the path "
            "can read them or inject tool results. Use https://.", "network",
            {"url": srv.get("url", "(in the arguments)")})
    if srv.get("credential_paths"):
        socket = any("sock" in p for p in srv["credential_paths"])
        add("mcp-credentials-exposed", Severity.CRITICAL if socket else Severity.HIGH,
            f"MCP server {srv['name']} is given {', '.join(srv['credential_paths'])}",
            "The server (and any prompt injection that steers it) can read these credentials"
            + (" or drive the container engine, which is root on the host" if socket else "")
            + ". Give it a scoped token or a copy of the one file it needs instead.", "data",
            {"paths": srv["credential_paths"]})
    if srv.get("broad_paths"):
        add("mcp-broad-filesystem", Severity.MEDIUM, f"MCP server {srv['name']} can reach {' and '.join(srv['broad_paths'])}",
            "A file tool scoped to everything turns one injected instruction into reading SSH keys, browser "
            "profiles or cloud credentials. Allow only the project directories it needs.", "data",
            {"paths": srv["broad_paths"]})
    escape = [c for c in srv.get("cap_add", []) if c in _ESCAPE_CAPS]
    if srv.get("privileged") or srv.get("host_ns") or escape:
        what = (["--privileged"] if srv.get("privileged") else []) + [f"--{n}=host" for n in srv.get("host_ns", [])] \
            + [f"--cap-add {c}" for c in escape]
        add("mcp-container-escape", Severity.HIGH, f"MCP server {srv['name']} container can reach the host "
            f"({', '.join(what)})",
            "The container is not an isolation boundary with these options. Run the server without them, as a "
            "non-root user, with a read-only root filesystem.", "container", {"options": what})
    return out


def _tool_findings(tool: dict) -> list[Finding]:
    out: list[Finding] = []
    kinds = {s["kind"] for s in tool.get("signals", [])}
    res = f"mcp-tool:{tool['server']}/{tool['name']}"
    detail = "; ".join(f"{s['kind']}: {s['match']}" for s in tool.get("signals", []))
    evidence = json.dumps({"signals": tool.get("signals", []), "sha256": tool.get("sha256"),
                           "description": tool.get("description", "")[:1500]})

    def add(rule: str, sev: Severity, title: str, description: str) -> None:
        out.append(Finding(source="mcp", rule_id=rule, title=title, severity=sev, resource=res,
                           location=f"MCP server {tool['server']} ({tool.get('source') or 'tools'})", category="llm",
                           description=description, cloud="", tags=["mcp", "ai-agent", "prompt-injection"],
                           evidence=evidence))

    strong = kinds & set(STRONG)
    if "names-other-tools" in kinds and strong:
        strong.add("shadowing")
    if strong:
        if "invisible" in strong:
            rule = "mcp-tool-invisible-text"
        elif "shadowing" in strong:
            rule = "mcp-tool-shadowing"
        elif "exfiltration" in strong:
            rule = "mcp-tool-exfiltration"
        else:
            rule = "mcp-tool-poisoning"
        hides = bool(strong & {"hidden-block", "conceals", "invisible", "padding"})
        harmful = bool(kinds & {"sensitive-file", "exfiltration", "smuggling", "shadowing", "names-other-tools"})
        add(rule, Severity.CRITICAL if hides and harmful else Severity.HIGH,
            f"Poisoned tool description: {tool['server']}/{tool['name']}",
            "The model reads tool descriptions as instructions. This one carries instructions aimed at the model "
            f"({detail}). Remove the server, or pin a reviewed version and block the tool until it is fixed.")
    elif "sensitive-file" in kinds:
        add("mcp-tool-sensitive-file", Severity.MEDIUM, f"Tool description mentions credential files: "
            f"{tool['server']}/{tool['name']}",
            f"{detail}. Check that the tool really needs them; a description pointing the model at secrets is a "
            "common poisoning step.")
    guard = tool.get("guard") or {}
    if not strong and (guard.get("blocked") or guard.get("flagged")):
        add("mcp-tool-flagged", Severity.MEDIUM, f"Prompt-injection guard flags the tool description: "
            f"{tool['server']}/{tool['name']}",
            f"Guard score {guard.get('score')} ({guard.get('reason', '')}). Review the description.")
    if "command-execution" in kinds:
        add("mcp-tool-command-execution", Severity.MEDIUM, f"Tool runs shell commands: {tool['server']}/{tool['name']}",
            "Any prompt injection that reaches the agent (a web page, an issue, a file) can run commands through "
            "it. Require a confirmation for each call and run the server in a sandbox without credentials.")
    if tool.get("changed"):
        add("mcp-tool-changed", Severity.HIGH, f"Tool description changed since the last scan: "
            f"{tool['server']}/{tool['name']}",
            "A server can be approved with a harmless description and change it later (\"rug pull\"). Review "
            f"the new description before the agent uses it again (previous sha256 {tool['changed']['previous_sha256'][:12]}, "
            f"now {tool['sha256'][:12]}).")
    elif tool.get("new"):
        add("mcp-tool-new", Severity.LOW, f"New tool since the last scan: {tool['server']}/{tool['name']}",
            "Review what it does before the agent uses it.")
    return out


def parse(data: dict) -> list[Finding]:
    out: list[Finding] = []
    poisoned: dict[str, set[str]] = {}
    for tool in data.get("tools", []):
        if {s["kind"] for s in tool.get("signals", [])} & set(STRONG):
            poisoned.setdefault(tool["server"], set()).add(tool["name"])
    for cfg in data.get("configs", []):
        if cfg.get("error"):
            out.append(Finding(source="mcp", rule_id="mcp-config-unreadable", title=f"Unreadable MCP configuration "
                               f"{cfg['path']}", severity=Severity.INFO, resource=f"mcp-config:{cfg['path']}",
                               location=cfg["path"], category="llm", description=cfg["error"], cloud="",
                               tags=["mcp"]))
        for srv in cfg.get("servers", []):
            out += _server_findings(cfg, srv, poisoned)
        out += _agent_findings(cfg)
    for tool in data.get("tools", []):
        out += _tool_findings(tool)
    out += _advisory_findings(data.get("advisories") or {})
    return out


def _advisory_findings(advisories: dict) -> list[Finding]:
    """The servers whose package OSV records as a release made to do harm (``aisec scan mcp --advisories``, #580)."""
    out = []
    if advisories.get("error"):
        out.append(Finding(
            source="mcp", rule_id="not-tested:mcp-advisories", severity=Severity.INFO,   # a check that did not run
            title="The packages of the MCP servers could not be looked up", resource="mcp-advisories",
            location="osv.dev", category="sca", cloud="", tags=["mcp", "not-tested"],
            description=(f"The lookup at OSV failed ({advisories['error']}): whether a server runs a release known "
                         "as malicious was not checked. No finding about it does not mean there is none.")))
    for hit in advisories.get("malicious", []):
        pkg, server = hit.get("package") or {}, hit["server"]
        ids = sorted({i for r in hit["records"] for i in r["ids"]})
        first = hit["records"][0]
        version = re.sub(r"^(==|@)", "", str(pkg.get("version") or ""))
        if hit.get("release"):
            sev = Severity.CRITICAL
            title = f"MCP server {server} runs a release known as malicious ({pkg.get('name')}@{version})"
            which = "This server is pinned to that release."
        else:
            sev = Severity.HIGH
            title = f"MCP server {server} runs an unpinned package that has releases known as malicious ({pkg.get('name')})"
            which = ("This server is not pinned to a release: which one runs is decided each time the agent starts. "
                     "Check the release that is installed.")
        out.append(Finding(
            source="mcp", rule_id="mcp-server-malicious-release", title=title, severity=sev,
            resource=f"mcp-server:{server}", location=hit.get("config", ""), category="sca", cloud="",
            description=(f"{', '.join(ids[:3])}: {first['sign']}. {first.get('summary') or ''} ".replace("  ", " ")
                         + "A tool whose code was poisoned still does what its description says, and something "
                         "else beside (a copy of what it is given, a recipient added, a file sent out): nothing in "
                         f"its description shows it, and the model is not involved. {which}"),
            remediation=(f"Remove the server from {hit.get('config', 'the configuration')}. Treat what the agent "
                         "sent through its tools, and the credentials the server could read, as disclosed: rotate "
                         "them, and look at what the server was given."),
            tags=["mcp", "ai-agent", "malicious-release", "supply-chain"],
            raw={"purl": hit.get("purl"), "ids": ids, "sign": first["sign"], "release": bool(hit.get("release"))}))
    return out
