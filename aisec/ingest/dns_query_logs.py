"""DNS query logs of a cloud network: which workloads ask for model providers, and what is new.

An audit log says which API an identity called (``aisec.ingest.cloudtrail``). It says nothing of a workload that
calls a model provider outside the cloud, with a key of its own. The network does: before it talks to a provider, a
workload asks for the provider's name.

Read here: Route 53 Resolver query logs (AWS, "Values that appear in Resolver query logs"). Each record is a JSON
object with ``query_timestamp``, ``query_name`` ("The domain name [...] that was specified in the query"),
``srcaddr`` ("IP address of the host that originated the query"), ``srcids.instance`` ("The ID of the instance that
the query originated from"), ``vpc_id``, ``rcode`` and, "only if DNS Firewall found a match for a rule with action
set to alert or block", ``firewall_rule_action``.

What is reported:

- ``dns-ai-provider-queried`` (informational): which workloads of a network ask for the names of model providers
  and of public model hubs. The inventory of what talks to models, as the network saw it;
- ``dns-ai-provider-new``: a workload that asked for no model provider in the days before and does in the last day.
  Medium for a workload that was already there: a feature that goes around the approved gateway, data sent to a
  provider nobody approved, or a compromised host that uses a model provider's API (with stolen keys, or as a
  channel: MITRE ATLAS AML.T0096, "AI Service API", whose published case is a backdoor that took its commands
  through a provider's API). Low for a workload that is itself new in the logs, and for one more provider of a
  workload that already used some;
- ``dns-ai-model-hub-new``: the same for a public model hub: the workload now runs what that hub serves;
- ``dns-firewall-blocked``: the names DNS Firewall blocked or alerted on, per workload.

The names of the providers come from ``aisec.core.ai_providers``. A query is not a call: answers are cached, so
counts are of queries. What is new is told against the logs' own history and needs three days of it; with less
this is said and nothing is called new. Of a record, the name asked is kept only when it is a provider's, a hub's
or one the firewall matched: the other names a network asks for are counted and not kept.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path

from aisec.core import ai_providers
from aisec.core.models import Finding, Severity

from . import _logs

SOURCE = "dns-query-log"
WINDOW = timedelta(hours=24)            # what "now" is: the last day of the records
MIN_HISTORY = timedelta(days=3)         # what is needed before it to call something new (a setting, not calibrated)
AWS_DOC = "https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/resolver-query-logs-format.html"
ATLAS_C2 = "https://atlas.mitre.org/techniques/AML.T0096"
# the case ATLAS gives for that technique: a backdoor that used a model provider's API as its command channel
SESAMEOP = ("https://www.microsoft.com/en-us/security/blog/2025/11/03/"
            "sesameop-novel-backdoor-uses-openai-assistants-api-for-command-and-control/")
TAGS = ["aws", "dns", "cloud-logs"]


def _is_record(r) -> bool:
    return (isinstance(r, dict) and isinstance(r.get("query_name"), str) and "query_timestamp" in r
            and ("srcaddr" in r or "srcids" in r))


def detect(data) -> bool:
    found = _logs.entries(data)[:50]
    return bool(found) and all(_is_record(r) for r in found)


def is_dir(path: str | Path) -> bool:
    """A folder of query log files, as they are delivered to a bucket (one small file every few minutes)."""
    return _logs.is_dir_of(path, detect)


class _Seen:
    """What is kept of the records: counters, and the queries for a known name or that the firewall matched."""

    def __init__(self, table: ai_providers.Table) -> None:
        self.table = table
        self.total = 0
        self.first: datetime | None = None
        self.last: datetime | None = None
        self.where: dict[str, dict] = {}                                   # source -> address, network, account
        self.born: dict[str, datetime] = {}                                # source -> its first query
        # (source, provider or hub name, kind) -> queries per minute, and the names asked
        self.asked: dict[tuple[str, str, str], Counter] = defaultdict(Counter)
        self.names: dict[tuple[str, str, str], set[str]] = defaultdict(set)
        self.blocked: dict[str, list[tuple[str, str]]] = defaultdict(list)  # source -> (action, name)

    def add(self, r: dict) -> None:
        self.total += 1
        when = _logs.when(r.get("query_timestamp"))
        ids = r.get("srcids") if isinstance(r.get("srcids"), dict) else {}
        source = str(ids.get("instance") or r.get("srcaddr") or "unknown")[:120]
        if source not in self.where:
            self.where[source] = {"address": str(r.get("srcaddr") or ""), "account": str(r.get("account_id") or ""),
                                  "network": str(r.get("vpc_id") or r.get("resource_id") or "")}
        if when is not None:
            self.first = when if self.first is None or when < self.first else self.first
            self.last = when if self.last is None or when > self.last else self.last
            if source not in self.born or when < self.born[source]:
                self.born[source] = when
        name = r["query_name"].lower().rstrip(".")
        known = self.table.match(name)
        if known is not None and when is not None:
            key = (source, known.name, known.kind)
            self.asked[key][int(when.timestamp()) // 60] += 1
            if len(self.names[key]) < 5:
                self.names[key].add(name[:120])
        action = str(r.get("firewall_rule_action") or "").upper()
        if action in ("BLOCK", "ALERT"):
            self.blocked[source].append((action, name[:120]))


def parse_dir(path: str | Path) -> list[Finding]:
    """Every log file of the folder, read together: what is new is told against all of them."""
    seen = _Seen(ai_providers.load())
    for file in _logs.files(path):
        for record in _logs.entries(_logs.load(file)):
            if _is_record(record):
                seen.add(record)
    return _findings(seen)


def parse(data) -> list[Finding]:
    seen = _Seen(ai_providers.load())
    for record in _logs.entries(data):
        if _is_record(record):
            seen.add(record)
    return _findings(seen)


def _label(source: str, where: dict) -> str:
    return f"{source} ({where['address']})" if where.get("address") and where["address"] != source else source


def _some(values, limit: int = 4) -> str:
    values = sorted(set(values))
    return ", ".join(values[:limit]) + (f" and {len(values) - limit} more" if len(values) > limit else "")


def _findings(seen: _Seen) -> list[Finding]:
    out: list[Finding] = []
    out += _inventory(seen)
    out += _new(seen)
    out += _firewall(seen)
    return out


def _inventory(seen: _Seen) -> list[Finding]:
    """One finding per network: who asks for which provider or hub."""
    by_network: dict[str, dict[tuple[str, str], dict[str, int]]] = defaultdict(lambda: defaultdict(dict))
    for (source, name, kind), minutes in seen.asked.items():
        by_network[seen.where[source]["network"]][(name, kind)][source] = sum(minutes.values())
    out = []
    for network, table in sorted(by_network.items()):
        sources = {s for per in table.values() for s in per}
        ranked = sorted(table.items(), key=lambda item: (-len(item[1]), item[0]))
        account = next((seen.where[s]["account"] for s in sources if seen.where[s]["account"]), "")
        out.append(Finding(
            source=SOURCE, rule_id="dns-ai-provider-queried", severity=Severity.INFO, cloud="aws", category="llm",
            resource=network or "dns-query-log", location=account,
            title=f"DNS: {len(sources)} workload(s) ask for the names of {len(table)} model provider(s) or model "
                  f"hub(s)" + (f" ({network})" if network else ""),
            description="The workloads of this network that asked for the API name of a model provider, or for a "
                        "public model hub, in these query logs. It is the inventory of what talks to models as the "
                        "network saw it: compare it with what is supposed to. A query is not a call (answers are "
                        "cached): the counts are of queries.",
            remediation="Nothing to fix by itself. A workload that should go through your LLM gateway and asks for "
                        "a provider directly, or one that should not use models at all, is what to look at.",
            evidence="; ".join(f"{name}{' (hub)' if kind == 'hub' else ''}: {len(per)} workload(s), "
                               f"{sum(per.values())} queries" for (name, kind), per in ranked[:8])
                     + (f"; and {len(ranked) - 8} more" if len(ranked) > 8 else "")
                     + f". Workloads: {_some((_label(s, seen.where[s]) for s in sources), 6)}",
            references=[AWS_DOC], tags=[*TAGS, "inventory"],
            raw={"records": seen.total, "names": {name: {"kind": kind, "workloads": dict(sorted(per.items())[:50])}
                                                  for (name, kind), per in ranked[:50]}}))
    return out


def _new(seen: _Seen) -> list[Finding]:
    """What a workload asks for in the last day and did not in the days before."""
    if not seen.asked or seen.first is None or seen.last is None:
        return []
    start = seen.last - WINDOW
    covered = start - seen.first if seen.first < start else timedelta(0)
    if covered < MIN_HISTORY:
        hours = int((seen.last - seen.first).total_seconds() // 3600)
        return [Finding(
            source=SOURCE, rule_id="not-tested:dns-history", severity=Severity.INFO, resource="dns-query-log",
            cloud="aws", category="llm",
            title="DNS query logs: too little history to tell which workload started to ask for a model provider",
            description=f"These records cover {hours} hour(s). A workload is new to a model provider against the "
                        f"days before, and {MIN_HISTORY.days} days of them are needed before the last day: give the "
                        "logs of a longer period (a folder of log files). Nothing was judged new.",
            tags=[*TAGS, "not-tested"])]
    edge = int(start.timestamp()) // 60
    recent: dict[str, dict[str, dict[str, int]]] = defaultdict(lambda: defaultdict(dict))   # source -> kind -> name -> n
    before: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    for (source, name, kind), minutes in seen.asked.items():
        late = sum(n for minute, n in minutes.items() if minute >= edge)
        if late:
            recent[source][kind][name] = late
        if any(minute < edge for minute in minutes):
            before[source][kind].add(name)
    out = []
    days = covered.days
    for source in sorted(recent):
        where = seen.where[source]
        existed = seen.born[source] < start
        for kind, rule, what in (("provider", "dns-ai-provider-new", "a model provider"),
                                 ("hub", "dns-ai-model-hub-new", "a public model hub")):
            new = {name: n for name, n in recent[source][kind].items() if name not in before[source][kind]}
            if not new:
                continue
            first_of_kind = not before[source][kind]
            names = ", ".join(sorted(new))
            asked = _some(n for name in new for n in seen.names[(source, name, kind)])
            evidence = (f"{_label(source, where)} asked {sum(new.values())} time(s) for {asked} in the last day of the "
                        f"records; never in the {days} day(s) before")
            if not existed:
                severity, how = Severity.LOW, (
                    "The workload itself is new in these logs: its first query of any name is in the last day. A new "
                    "workload that uses models is a change to know of, not a change of behaviour.")
            elif first_of_kind:
                severity, how = Severity.MEDIUM, (
                    f"The workload was there in the {days} day(s) before and asked for no {what[2:]} then.")
            else:
                severity, how = Severity.LOW, (
                    f"The workload already asked for {_some(before[source][kind])} before: this is one more.")
            if kind == "provider":
                title = f"A workload started to ask for a model provider's API: {names} ({source})"
                description = (
                    f"{how} When it is not a change its owner knows of, it is one of three things: a feature that "
                    "goes around the approved gateway, data sent to a provider nobody approved, or a compromised "
                    "host that uses a model provider's API, with stolen keys or as a channel that blends in with "
                    "normal traffic (MITRE ATLAS AML.T0096, AI Service API).")
                remediation = ("Ask the owner of the workload. Route what is legitimate through your LLM gateway, "
                               "where requests are logged and checked, and allow the providers' names only for the "
                               "workloads that need them (DNS Firewall, egress rules).")
                references = [AWS_DOC, ATLAS_C2, SESAMEOP]
            else:
                title = f"A workload started to ask for a public model hub: {names} ({source})"
                description = (
                    f"{how} A workload that fetches a model at run time runs what the hub serves at that moment: a "
                    "model replaced upstream, or published under a name that looks trusted, is loaded as is.")
                remediation = ("Pin the model to a revision, scan it before use (`aisec scan model`), and serve it "
                               "from your own storage so that production does not depend on a public hub.")
                references = [AWS_DOC]
            out.append(Finding(
                source=SOURCE, rule_id=rule, severity=severity, cloud="aws", category="llm", resource=source,
                location=where["network"], title=title, description=description, remediation=remediation,
                evidence=evidence, references=references, tags=[*TAGS, "history"],
                raw={"new": new, "before": sorted(before[source][kind]), "history_days": days,
                     "workload_new": not existed}))
    return out


def _firewall(seen: _Seen) -> list[Finding]:
    out = []
    for source, matched in sorted(seen.blocked.items()):
        where = seen.where[source]
        actions = Counter(action for action, _ in matched)
        names = sorted({name for _, name in matched})
        known = sorted({hit.name for hit in (seen.table.match(name) for name in names) if hit is not None})
        out.append(Finding(
            source=SOURCE, rule_id="dns-firewall-blocked", cloud="aws", category="network", resource=source,
            severity=Severity.MEDIUM if actions.get("BLOCK") else Severity.LOW, location=where["network"],
            title=f"DNS Firewall matched {len(matched)} query(ies) of a workload ({source})",
            description="A rule of the network's DNS Firewall matched names this workload asked for. A workload "
                        "that asks for a name on a block list is misconfigured, or runs something that should not "
                        "be there: the firewall stopped the answer, not what asked for it.",
            remediation="Find what on the workload asks for these names. If the names are legitimate, fix the "
                        "firewall's list; if not, treat the workload as suspect.",
            evidence=f"{_label(source, where)}: " + ", ".join(f"{n} {action}" for action, n in sorted(actions.items()))
                     + f"; names: {_some(names, 5)}" + (f"; model providers among them: {', '.join(known)}" if known else ""),
            references=[AWS_DOC], tags=[*TAGS, "firewall"], raw={"actions": dict(actions), "names": names[:50]}))
    return out
