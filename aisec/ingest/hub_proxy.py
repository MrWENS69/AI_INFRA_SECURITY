"""The access log of a web proxy: a repository of the Hugging Face Hub that serves as a mailbox.

MITRE ATLAS AML.T0120 (AI Artifact Repository): "Commands, payloads, or tasking may be placed in repository objects for a
compromised system to retrieve or poll. The compromised system may then write execution results, status, or collected
information back to the repository for retrieval by the adversary." Hugging Face saw it on its own platform in July 2026:
"Attacker-controlled public datasets on our own platform as dead-drops: payloads and stolen data staged as gzipped blobs in
dataset commits and side branches" (https://huggingface.co/blog/agent-intrusion-technical-timeline).

The Hub is a service that a network allows, so its address says nothing: what tells is what one machine does with one
repository. Read in the log of a real Squid, with the real ``huggingface_hub`` and ``git`` behind it:

- a machine that uses a model reads it, then asks whether it changed; one that publishes writes, and reads once; a training
  run writes a checkpoint after the other, and does not read them back;
- one that waits for orders reads the same place again and again, where the content can change (a branch, not a commit), and
  answers in the same repository.

Each file is a request to ``/<repository>/resolve/<revision>/<file>``, each upload ends with a POST to
``/api/<kind>/<repository>/commit/<branch>`` or, with git, to ``/<repository>/git-receive-pack``. The proxy sees them only if
it opens TLS (``ssl_bump`` in Squid). Without this the log holds ``CONNECT huggingface.co:443``, which is reported as not
tested. Two formats are read: Squid's own, and the "combined" one of web servers when it holds whole addresses, as a proxy
writes them.

Findings:

- ``hub-repository-as-mailbox``: medium, high for a repository outside the namespaces declared as yours. A repository of yours
  is not reported. A bot that serves a queue kept in a dataset does the same thing: accept it, it is one finding per client
  and repository;
- ``hub-write-outside-namespaces``: a write to somebody else's repository, when yours are declared;
- ``hub-repositories-written`` (informational): who writes where, when none is declared.

What it does not see: a machine that changes address at each run, and a repository read by one machine and written by
another. The numbers below are settings, chosen on a lab and not measured on a real network.
"""
from __future__ import annotations

import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote, urlsplit

from aisec.core.models import Finding, Severity

from . import _logs

SOURCE = "hub-proxy-log"
HOSTS = {"huggingface.co", "www.huggingface.co", "hf.co"}
ANSWERS = 3                     # how many times the client read, then wrote
READS_PER_ANSWER = 2            # how often it looked at one place for each time it wrote: most looks find nothing new

_NATIVE = re.compile(r"(?P<at>\d{9,11}\.\d{3}) +-?\d+ (?P<ip>\S+) [A-Z_]+/(?P<code>\d{3}) \d+ (?P<method>[A-Z]+) (?P<url>\S+) "
                     r"(?P<user>\S+) [A-Z_]+/\S+ \S+")
_COMBINED = re.compile(r'(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<at>[^\]]+)\] "(?P<method>[A-Z]+) (?P<url>\S+) HTTP/[\d.]+" '
                       r"(?P<code>\d{3}) ")
_ID = r"(?P<id>[^/]+/[^/]+?)"
_API = re.compile(rf"/api/(?P<kind>model|dataset|space)s/{_ID}(?:/(?P<what>[a-z-]+)(?:/(?P<revision>[^/]+))?(?:/.*)?)?$")
_CACHED = re.compile(rf"/api/resolve-cache/(?P<kind>model|dataset|space)s/{_ID}/[0-9a-f]{{40}}/.*$")
_FILE = re.compile(rf"/(?:(?P<kind>dataset|space)s/)?{_ID}/(?:resolve|raw)/(?P<revision>[^/]+)/.+$")
_GIT = re.compile(rf"/(?:(?P<kind>dataset|space)s/)?{_ID}(?:\.git)?/(?P<service>git-upload-pack|git-receive-pack)$")
_COMMIT_ID = re.compile(r"[0-9a-f]{40}$")
_READS = {None, "revision", "tree", "commits", "refs", "paths-info"}        # not preupload nor the xet tokens: part of a write


def _record(line: str):
    return _NATIVE.match(line) or _COMBINED.match(line)


def is_file(path: str | Path) -> bool:
    """The access log of a proxy: a web server writes the path of a request, a proxy its whole address."""
    path = Path(path)
    if not path.is_file():
        return False
    with path.open("rb") as handle:
        head = handle.read(65536).decode("utf-8", errors="replace").split("\n")[:50]
    return any(r and (r["method"] == "CONNECT" or r["url"].startswith(("http://", "https://"))) for r in map(_record, head))


def _when(at: str) -> str:
    try:
        moment = datetime.fromtimestamp(float(at), timezone.utc)
    except ValueError:
        try:
            moment = datetime.strptime(at, "%d/%b/%Y:%H:%M:%S %z").astimezone(timezone.utc)
        except ValueError:
            return ""
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _act(method: str, path: str) -> tuple[str, str, str] | None:
    """What a request does to a repository: (``read``, ``write``), the repository, and the place that was read when its
    content can change ("" for a commit, which never does)."""
    git = _GIT.match(path)
    if git:
        return ("write" if git["service"] == "git-receive-pack" else "read", _name(git), git["service"]) if method == "POST" else None
    if _CACHED.match(path):
        return "read", _name(_CACHED.match(path)), ""
    file = _FILE.match(path)
    if file:
        return ("read", _name(file), "" if _COMMIT_ID.match(file["revision"]) else path) if method in ("GET", "HEAD") else None
    api = _API.match(path)
    if api and api["what"] == "commit" and method == "POST":
        return "write", _name(api), ""
    if api and api["what"] in _READS and method in ("GET", "HEAD", "POST"):
        return "read", _name(api), "" if _COMMIT_ID.match(api["revision"] or "") else path
    return None


def _name(match: re.Match) -> str:
    kind = match["kind"] or "model"
    return match["id"] if kind == "model" else f"{kind}s/{match['id']}"


def _namespace(repository: str) -> str:
    return repository.split("/")[-2].lower()


def _some(names) -> str:
    names = sorted(set(names))
    return ", ".join(names[:5]) + (f" and {len(names) - 5} more" if len(names) > 5 else "")


def _finding(rule_id: str, severity: Severity, title: str, resource: str, description: str, remediation: str, raw: dict,
             tags: tuple[str, ...] = ()) -> Finding:
    return Finding(source=SOURCE, rule_id=rule_id, severity=severity, title=title, category="llm", resource=resource,
                   description=description, remediation=remediation, tags=[*tags, "llm", "model-hub", "network"], raw=raw)


def parse_lines(lines, namespaces: tuple[str, ...] | list[str] = ()) -> list[Finding]:
    """``namespaces``: the users and organisations of the Hub that are yours."""
    ours = {n.strip().strip("/").lower() for n in namespaces} - {""}
    acts: dict[tuple[str, str], list] = {}
    tunnels, seen = Counter(), set()
    for line in lines:
        record = _record(line)
        if not record:
            continue
        client = unquote(record["user"]) if record["user"] != "-" else record["ip"]
        if record["method"] == "CONNECT":
            if record["url"].rpartition(":")[0].lower() in HOSTS:
                tunnels[client] += 1
            continue
        try:
            url = urlsplit(record["url"])
            host = (url.hostname or "").lower()
        except ValueError:
            continue
        if host not in HOSTS:
            continue
        seen.add(client)
        act = _act(record["method"], unquote(url.path)) if record["code"][0] in "23" else None
        if act:
            acts.setdefault((client, act[1]), []).append((act[0], record["method"], act[2], _when(record["at"])))

    findings, written = [], {}
    for (client, repository), done in acts.items():
        writes = sum(1 for what, *_ in done if what == "write")
        if not writes:
            continue
        written.setdefault(client, {})[repository] = (writes, done)
        if _namespace(repository) in ours:
            continue
        # the client asks for the head of a file, then for the file if it changed: one look, not two
        looks: dict[str, Counter] = {}
        for what, method, place, _ in done:
            if what == "read" and place:
                looks.setdefault(place, Counter())[method] += 1
        polls = max((max(c.values()) for c in looks.values()), default=0)
        kinds = [what for what, *_ in done]
        answers = sum(1 for before, now in zip(kinds, kinds[1:]) if (before, now) == ("read", "write"))
        if answers >= ANSWERS and polls >= READS_PER_ANSWER * answers:
            findings.append(_finding(
                "hub-repository-as-mailbox", Severity.HIGH if ours else Severity.MEDIUM,
                f"{client} waits on a repository of the Hub and answers in it: {repository}", f"hub:{client}:{repository}",
                f"{client} looked {polls} times at the same place of huggingface.co/{repository}, and wrote to that repository "
                f"{writes} times in between. A program that uses a model does not write to it, and one that publishes does not wait "
                "for a change. A repository can carry orders one way and results the other, on a site the network allows"
                + (f"; this one is not in the namespaces you declared ({_some(ours)})." if ours else "."),
                "Find the program on that machine and read the history of the repository, branches included. If it is a bot of "
                "yours that serves a queue, accept the finding or declare its namespace. If nobody knows it: isolate the machine, "
                "revoke the Hub tokens it could read, and keep a copy of the repository before it is deleted.",
                {"looks": polls, "writes": writes, "answers": answers, "first": done[0][3], "last": done[-1][3]}))
    if ours:
        for client, repositories in written.items():
            other = {r: v for r, v in repositories.items() if _namespace(r) not in ours}
            for namespace in sorted({_namespace(r) for r in other}):
                names = [r for r in other if _namespace(r) == namespace]
                done = [act for r in names for act in other[r][1] if act[0] == "write"]
                findings.append(_finding(
                    "hub-write-outside-namespaces", Severity.MEDIUM,
                    f"{client} wrote to a repository of the Hub that is not yours: {_some(names)}", f"hub:{client}:{namespace}",
                    f"{client} wrote {len(done)} times to {_some(names)}. The namespaces you declared are {_some(ours)}: what was "
                    "written left your organisation, for everybody if the repository is public.",
                    "Ask who runs this program and what it sent. If the namespace is yours, or a partner's, declare it. To prevent it, "
                    "give the machines tokens that write to your organisation alone (fine-grained tokens).",
                    {"writes": len(done), "repositories": sorted(names)[:20], "first": min(a[3] for a in done),
                     "last": max(a[3] for a in done)}))
    elif written:
        total = {r for repositories in written.values() for r in repositories}
        findings.append(_finding(
            "hub-repositories-written", Severity.INFO, f"{len(total)} repositories of the Hub are written to from this network",
            "hub-writes", "; ".join(f"{client}: {_some(repositories)}" for client, repositories in sorted(written.items())[:20]) + ".",
            "Declare the namespaces that are yours (`namespaces` of the collector): a write to any other is then a finding of its own.",
            {"clients": {c: sorted(r)[:20] for c, r in sorted(written.items())[:50]}}))
    closed = {client: n for client, n in tunnels.items() if client not in seen}
    if closed:
        findings.append(_finding(
            "not-tested:hub-requests", Severity.INFO, "The proxy did not see what was done on the Hub", "hub-requests",
            f"{sum(closed.values())} connections to the Hub from {_some(closed)} went through without being opened: the log holds the "
            "name of the site and not the repository, so nothing is said of what was read or written.",
            "To see it, have the proxy open TLS to huggingface.co (ssl_bump in Squid) with a certificate your machines trust. If you "
            "do not want this, the DNS log says which machines use the Hub, and a mirror of your own says what they take.",
            {"connections": dict(sorted(closed.items())[:50])}, ("not-tested",)))
    return findings


def parse_file(path: str | Path, namespaces: tuple[str, ...] | list[str] = ()) -> list[Finding]:
    return parse_lines(_logs.lines([Path(path)]), namespaces)


def parse_rotated(path: str | Path, namespaces: tuple[str, ...] | list[str] = ()) -> list[Finding]:
    return parse_lines(_logs.lines(_logs.rotated(path)), namespaces)
