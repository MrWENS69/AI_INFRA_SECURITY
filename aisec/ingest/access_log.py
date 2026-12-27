"""The access log of a web server or of a model server: who looks for AI services on it, and what they found.

MITRE ATLAS AML.T0006 (Active Scanning): "Adversaries may actively scan for publicly reachable AI systems and resources for
targeting." It is ordinary on the Internet: four decoy Ollama servers were asked 290,887 times by 2,793 addresses in 84 days
(OllamaDrama, https://arxiv.org/abs/2609.29757). So the scan is written once, for information, and what matters is said
apart: an AI service that answered.

AML.T0006.003 (Probe AI Agent Trigger Channels): "Adversaries may send crafted inputs to potential public triggers, such as
email addresses, webhooks, or messaging channels, to elicit a response that indicates an invocation of agentic activity." In a
web log it is one client that tries the names of webhooks: the program a webhook was made for knows its address.

Three formats are read, each taken from the real program: "combined" and "common" (nginx, Apache, most web servers), the one of
Ollama (``[GIN] ...``) and the one of uvicorn (vLLM, LiteLLM, Chroma, LangServe), also inside the lines of a program that has
its own log (Open WebUI, as text and as JSON). The last two give no size.

Findings:

- ``ai-service-found-from-internet``: medium, one per service: a public address asked for the list of the models, or for
  another address only such a service has, was answered, and did not use the service. 1,320 addresses found
  a decoy: 821 did only that. A client that has a model answer, or that opens the other pages of the service, is one of
  its users;
- ``ai-services-searched`` (informational): how many public addresses looked for AI services that are not here;
- ``agent-triggers-probed``: low, medium when a name was found: one client that tried several names of webhooks;
- ``not-tested:access-log-clients``: no client of the log has a public address, so nothing can be said of the Internet.

Many sites answer every address with their home page (single-page applications, n8n, Open WebUI): an answer of the size of that
page is not an AI service. The name of a webhook that was found is not written: it is often all that protects it.
"""
from __future__ import annotations

import ipaddress
import re
from collections import Counter
from pathlib import Path

from aisec.core.models import Finding, Severity

from . import _logs

SOURCE = "access-log"
GUESSES = 5                     # different names of webhooks that did not exist, from one client
FAMILIES = 4                    # a server that answers for this many kinds of AI services answers for anything

_COMBINED = re.compile(r'(?:[^\s:]+:\d+ )?(?P<ip>[^\s"]+) [^\["]{1,200}\[(?P<at>[^\]]{10,40})\] "(?P<method>[A-Z]+) (?P<path>/\S*)'
                       r'(?: HTTP/[\d.]+)?" (?P<code>\d{3}) (?P<size>\d+|-)')
_GIN = re.compile(r'\[GIN\] (?P<at>\d{4}/\d\d/\d\d - \d\d:\d\d:\d\d) \| +(?P<code>\d{3}) \|[^|]{1,40}\| +(?P<ip>\S+) \| '
                  r'(?P<method>[A-Z]+) +"(?P<path>/[^"]*)"')
# what uvicorn writes of a request, whatever the program puts before it: "INFO:     " (its own), date, level and function (Open
# WebUI, through loguru), or a JSON object that holds it, its quotes escaped (Open WebUI with LOG_FORMAT=json)
_UVICORN = re.compile(r'(?<![^\s"])(?P<ip>[^\s"]{1,64}):\d+ - \\?"(?P<method>[A-Z]+) (?P<path>/[^\s"\\]*) HTTP/[\d.]+\\?" (?P<code>\d{3})\b')
# without the size of the answers, two other signs of a site that gives its home page for any address: it "has" the files that
# scanners ask everywhere, or it is Open WebUI, which does so (SPAStaticFiles in its main.py) and says its name in its own log
_NOWHERE = re.compile(r"/(?:\.env|\.git/|\.aws/|wp-|.*\.php$)")
_OPEN_WEBUI = re.compile(r"\bopen_webui\.|/api/v1/auths/")
_COLOURS = re.compile(r"\x1b\[[\d;]*m")      # a log taken from a terminal (docker run -t)

MODELS = "a model server"
# addresses that say which service is there, each one answered by the real service (aisec/collectors/web/recon.py asks for them
# too). Left out because sites have them for something else: /api/version, /config, /info, /collections (a shop)
SERVICES = (
    (MODELS, re.compile(r"/(?:api/(?:tags|ps|show)|v1/models)$")),
    ("Jupyter", re.compile(r"/api/kernels(?:pecs)?$")),
    ("MLflow", re.compile(r"/(?:ajax-)?api/2\.0/mlflow/")),
    ("Gradio", re.compile(r"/gradio_api/")),
    ("Chroma", re.compile(r"/api/v[12]/heartbeat$")),
    ("Weaviate", re.compile(r"/v1/(?:meta|schema)$")),
    ("Langflow", re.compile(r"/api/v1/validate/code$")),
    ("n8n", re.compile(r"/rest/settings$")),
    ("ComfyUI", re.compile(r"/(?:system_stats|object_info)$")),
    ("an MCP server", re.compile(r"/mcp$")),
    ("an agent that publishes its card", re.compile(r"/\.well-known/agent(?:-card)?\.json$")),
)
_LOOKS = re.compile(r"/(?:favicon\.ico|robots\.txt|api/version)?$")          # asked for by a scan as well: not a use
_USES = re.compile(r"/(?:api/(?:chat|generate|embed|embeddings)|v1/(?:chat/completions|completions|embeddings|messages|responses))$")
_TRIGGER = re.compile(r"/(?:api/(?:v\d+/)?)?(?:webhooks?(?:-test)?|hooks?)/(?P<name>.+)$")

# not "is_private" of the standard library, which counts the addresses of documentation: they stand for public ones
_INSIDE = [ipaddress.ip_network(n) for n in ("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
                                             "172.16.0.0/12", "192.168.0.0/16", "::1/128", "fc00::/7", "fe80::/10")]


def _record(line: str):
    if "\x1b" in line:
        line = _COLOURS.sub("", line)
    return _COMBINED.match(line) or _GIN.search(line) or _UVICORN.search(line)


def is_file(path: str | Path) -> bool:
    path = Path(path)
    if not path.is_file():
        return False
    with path.open("rb") as handle:
        head = handle.read(65536).decode("utf-8", errors="replace").split("\n")
    return any(map(_record, head))


def _public(client: str) -> bool:
    try:
        address = ipaddress.ip_address(client.strip("[]").split("%")[0])
    except ValueError:
        return client != "localhost"         # the server writes names (HostnameLookups)
    address = getattr(address, "ipv4_mapped", None) or address
    return not any(address in net for net in _INSIDE if net.version == address.version)


def _service(path: str) -> str:
    return next((name for name, pattern in SERVICES if pattern.match(path)), "")


def _some(names, most: int = 5) -> str:
    names = list(names)
    return ", ".join(names[:most]) + (f" and {len(names) - most} more" if len(names) > most else "")


def _count(n: int, one: str, many: str) -> str:
    return f"{n} {one if n == 1 else many}"


def _finding(rule_id: str, severity: Severity, title: str, resource: str, description: str, remediation: str, raw: dict,
             tags: tuple[str, ...] = ()) -> Finding:
    return Finding(source=SOURCE, rule_id=rule_id, severity=severity, title=title, category="llm", resource=resource,
                   description=description, remediation=remediation, tags=[*tags, "llm", "network", "scan"], raw=raw)


def parse_lines(lines, name: str = "access.log") -> list[Finding]:
    """``name``: the log, as it is written in the findings."""
    asked: Counter = Counter()                  # (client, service, path, answered, size): requests
    used: set[str] = set()                      # clients that had a model answer
    busy: set[str] = set()                      # clients that were given anything else
    inside = outside = any_address = False
    homes: set[int] = set()
    guesses: dict[str, dict] = {}
    for line in lines:
        any_address = any_address or bool(_OPEN_WEBUI.search(line))
        record = _record(line)
        if not record:
            continue
        client, method, code = record["ip"], record["method"], record["code"]
        path = record["path"].split("?")[0]
        answered = code[0] == "2"
        size = record.groupdict().get("size")
        size = int(size) if size and size != "-" else None
        public = _public(client)
        outside, inside = outside or public, inside or not public
        if path == "/" and answered and method == "GET" and size:
            homes.add(size)
        if size is None and answered and method == "GET" and _NOWHERE.match(path):
            any_address = True
        trigger = _TRIGGER.match(path)
        if trigger:
            seen = guesses.setdefault(client, {"wrong": {}, "found": set(), "first": record["at"] if "at" in record.groupdict()
                                               else "", "last": ""})
            if code == "404":
                seen["wrong"].setdefault(trigger["name"], None)
            elif answered and trigger["name"] not in seen["wrong"] and seen["wrong"]:
                seen["found"].add(trigger["name"])
            seen["last"] = record.groupdict().get("at") or ""
        if not public or method == "HEAD":
            continue
        service = _service(path)
        if service:
            asked[client, service, path, answered, size] += 1
        elif answered and method == "POST" and _USES.match(path):
            used.add(client)
        elif answered and not _LOOKS.match(path):
            busy.add(client)

    kinds: dict[str, set[str]] = {}
    given: dict[str, set[str]] = {}
    for client, service, _, answered, _ in asked:
        kinds.setdefault(client, set()).add(service)
        if answered:
            given.setdefault(client, set()).add(service)
    anything = any_address or any(len(k) >= FAMILIES for k in given.values())

    def home_page(size: int | None) -> bool:
        """Is this answer the page the site gives for any address? Without sizes, by the number of services it would be."""
        if size is None or not homes:
            return anything
        return any(abs(size - home) <= max(16, home // 50) for home in homes)

    def uses(client: str, service: str) -> bool:
        return client in used or (service != MODELS and client in busy and len(kinds[client]) == 1)

    there: dict[str, dict] = {}
    searched: dict[str, set[str]] = {}          # service: the clients that looked for it and got nothing
    for (client, service, path, answered, size), n in asked.items():
        if answered and not home_page(size):
            entry = there.setdefault(service, {"clients": Counter(), "paths": Counter()})
            entry["clients"][client] += n
            entry["paths"][path] += n
        else:
            searched.setdefault(service, set()).add(client)

    findings = []
    for service, entry in there.items():
        looked = [c for c in entry["clients"] if not uses(c, service)]
        if not looked:
            continue
        users = len(entry["clients"]) - len(looked)
        paths = _some(p for p, _ in entry["paths"].most_common())
        who = _count(len(looked), "client", "clients") + " on the Internet"
        findings.append(_finding(
            "ai-service-found-from-internet", Severity.MEDIUM, f"{who} found {service} here", f"{name}:{service}",
            f"{paths} answered {who}, and " + ("it" if len(looked) == 1 else "they") + " did not use the service"
            + (f" ({_count(users, 'other client', 'other clients')} did)" if users else "")
            + ". This is how exposed AI services are found and listed before anything else is tried on them. A client that has the "
            "right to use the service looks the same: the log does not say whether a key was asked for.",
            "From outside, without a key, ask for the same address (`aisec recon web --url`). If it answers, put the service behind "
            "a proxy that asks for authentication, or on a private address. If it is a public service of yours, accept the finding.",
            {"paths": dict(entry["paths"].most_common(10)), "clients": dict(Counter(
                {c: entry["clients"][c] for c in looked}).most_common(20)), "looked": len(looked), "users": users}))
    absent = {s: c for s, c in searched.items() if s not in there}
    if absent:
        clients = set().union(*absent.values())
        order = sorted(absent, key=lambda s: (-len(absent[s]), s))
        findings.append(_finding(
            "ai-services-searched", Severity.INFO,
            f"{_count(len(clients), 'client', 'clients')} on the Internet looked for AI services that are not on this server",
            f"{name}:searched",
            "They asked for " + "; ".join(f"{s} ({len(absent[s])})" for s in order[:8]) + ", and none answered"
            + (" (this server gives its home page for any address)" if any(
                answered and home_page(size) for *_, answered, size in asked) else "")
            + ". Whoever scans one address scans the others: a service of yours on another port or another machine is found the same way.",
            "Nothing to do on this server. Check that the AI services you run elsewhere are not reachable from the Internet "
            "(`aisec recon network`, `aisec recon web`). A program of yours set to a wrong address appears here too.",
            {"services": {s: len(absent[s]) for s in order}, "clients": len(clients)}))
    for client, seen in guesses.items():
        if len(seen["wrong"]) < GUESSES:
            continue
        found = len(seen["found"])
        findings.append(_finding(
            "agent-triggers-probed", Severity.MEDIUM if found else Severity.LOW,
            f"{client} tried the names of webhooks" + (" and found one" if found == 1 else f" and found {found}" if found else ""),
            f"{name}:{client}",
            f"{client} called {len(seen['wrong'])} webhooks that do not exist ({_some(seen['wrong'])})"
            + (f", and {'one' if found == 1 else found} that did answer: what is behind was started. The name is in the log and not "
               "here, since it may be all that protects it." if found else "; none of its tries was answered.")
            + " A webhook can start an AI agent, whose answer then says that it is one.",
            ("Read what this call started, and what the agent did with it. " if found else "")
            + "Have each webhook ask for a credential (header, basic or JWT authentication in n8n) rather than rely on its name, and "
            "give it a name that cannot be guessed. If this is a test of yours, accept the finding.",
            {"tried": len(seen["wrong"]), "found": found, "first": seen["first"], "last": seen["last"]}))
    if inside and not outside:
        findings.append(_finding(
            "not-tested:access-log-clients", Severity.INFO, "No client of this log has a public address", f"{name}:clients",
            "Every request comes from a private address. Either nothing from the Internet reaches this server, or a load balancer or "
            "a proxy in front of it writes its own address in place of the client's: nothing was looked for in that case.",
            "If a proxy is in front, read its log, or have this server write the address of the client (real_ip in nginx, "
            "mod_remoteip in Apache, --forwarded-allow-ips in uvicorn). If the server is private, accept the finding.",
            {}, ("not-tested",)))
    return findings


def parse_file(path: str | Path) -> list[Finding]:
    return parse_lines(_logs.lines([Path(path)]), Path(path).name)


def parse_rotated(path: str | Path) -> list[Finding]:
    return parse_lines(_logs.lines(_logs.rotated(path)), Path(path).name)
