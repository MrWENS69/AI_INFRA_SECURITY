"""VPC Flow Logs: an AI service inside the network that an address outside it talked to.

A flow record has no name, only addresses and ports. It still says what no other log says: that a service which
runs models inside the network (an inference server, a vector database, a notebook) took a connection from outside.
A configuration can look closed and the flows show the opposite, and a configuration can be open for months before
anyone comes: the flows say whether someone did.

The format, from AWS's documentation ("Flow log records"): "Each record is a string with fields separated by
spaces". The default format has fourteen fields: ``version account-id interface-id srcaddr dstaddr srcport dstport
protocol packets bytes start end action log-status``. A custom format names its fields in the first line of each
file delivered to a bucket. ``action`` is ``ACCEPT`` or ``REJECT``; ``log-status`` is ``OK``, ``NODATA`` ("There was
no network traffic to or from the network interface during the aggregation interval") or ``SKIPDATA`` ("Some flow
log records were skipped during the aggregation interval. This might be because of an internal capacity constraint,
or an internal error"). Two custom fields say who opened a connection: ``tcp-flags`` ("SYN — 2", "SYN-ACK — 18",
"FIN — 1", "RST — 4", a bitmask over the interval) and ``flow-direction`` (``ingress | egress``).

What is reported:

- ``flow-ai-service-reached-from-internet``, per interface, address and port: accepted records from an address
  outside the private ranges to the port of an AI service. High when the records go both ways (the service
  answered: with ``tcp-flags``, a SYN in and a SYN-ACK back, which is AWS's own example of a connection); medium
  when only the way in is in the records. Refused attempts are counted in the evidence, never alarmed on: every
  public address is scanned all day.
- ``not-tested:flow-skipped``: intervals whose records were skipped. What happened then is not in the logs.
- ``not-tested:flow-fields``: a custom format without the fields this needs.

What a flow record cannot say, and is said in the finding: the default format does not say which side opened a
connection, so there the answer of a server to a connection the workload opened itself is told apart by its port
(below 1024) only. A service published through a load balancer shows the balancer's address, not the client's: it
is not seen here. The port is the service's usual one: something else may listen on it.
"""
from __future__ import annotations

import gzip
import ipaddress
from collections import defaultdict
from pathlib import Path

from aisec.core.models import Finding, Severity

from . import _logs, host

SOURCE = "vpc-flow-log"
AWS_DOC = "https://docs.aws.amazon.com/vpc/latest/userguide/flow-log-records.html"
DEFAULT = ("version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action "
           "log-status").split()
NEEDED = ("srcaddr", "dstaddr", "srcport", "dstport", "action")
STATUSES = ("OK", "NODATA", "SKIPDATA")
# the usual ports of AI services: the table of the host inventory (model servers, vector databases, model apps),
# and notebooks
AI_PORTS = {port: host.SENSITIVE_PORTS[port][0] for port in (11434, 1234, 7860, 8501, 6333, 6334, 19530)} | {8888: "Jupyter"}
INSIDE = [ipaddress.ip_network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
                                                "127.0.0.0/8", "169.254.0.0/16", "fc00::/7", "fe80::/10", "::1/128")]
SYN, ACK = 2, 16
TAGS = ["aws", "network", "cloud-logs"]
MAX_SOURCES = 1000


def _header(tokens: list[str]) -> bool:
    return len(tokens) >= 2 and "srcaddr" in tokens and "dstaddr" in tokens and all(
        t and t[0].isalpha() and t.replace("-", "").isalnum() and t.islower() for t in tokens)


def _default(tokens: list[str]) -> bool:
    return (len(tokens) == len(DEFAULT) and tokens[0].isdigit() and (tokens[1].isdigit() or tokens[1] == "-")
            and tokens[2].startswith("eni-") and tokens[-1] in STATUSES)


def _is_flow_line(line: str) -> bool:
    tokens = line.split()
    return _header(tokens) or _default(tokens)


def _lines(path: Path):
    """The lines of one file, gzip or not, without holding the file in memory."""
    with path.open("rb") as handle:
        packed = handle.read(2) == b"\x1f\x8b"
    opener = gzip.open if packed else open
    read = 0
    with opener(path, "rt", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            read += len(line)
            if read > _logs.MAX_BYTES:
                raise ValueError(f"{path.name}: more than {_logs.MAX_BYTES >> 20} MiB once expanded")
            yield line.rstrip("\r\n")


def is_file(path: str | Path) -> bool:
    """A text file of flow records: its first line is a header, or a record of the default format."""
    path = Path(path)
    if not path.is_file():
        return False
    try:
        with path.open("rb") as handle:
            packed = handle.read(2) == b"\x1f\x8b"
        with (gzip.open if packed else open)(path, "rb") as handle:
            start = handle.read(4096)           # a record is a short line: a large JSON input is not read twice
    except (OSError, EOFError):
        return False
    lines = start.decode("utf-8", errors="replace").lstrip().split("\n")
    if len(lines) < 2 and len(start) == 4096:
        return False                            # no end of line in sight: not a flow record
    return not lines[0].startswith(("{", "[")) and _is_flow_line(lines[0])


def is_dir(path: str | Path) -> bool:
    path = Path(path)
    if not path.is_dir():
        return False
    first = next((p for p in sorted(path.rglob("*")) if p.is_file() and p.name.endswith(_logs.SUFFIXES)), None)
    return first is not None and is_file(first)


def _messages(data) -> list[str]:
    """The records of an export of CloudWatch Logs (``aws logs filter-log-events``), where each is a message."""
    if not (isinstance(data, dict) and isinstance(data.get("events"), list)):
        return []
    return [event["message"] for event in data["events"] if isinstance(event, dict) and isinstance(event.get("message"), str)]


def detect(data) -> bool:
    found = _messages(data)[:50]
    return bool(found) and all(_default(message.split()) for message in found)


def _inside(address: str) -> bool | None:
    """True for an address of a private range, False for one outside them, None for what is not an address."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return None
    if ip.is_multicast or ip.is_unspecified:
        return None
    return any(ip.version == net.version and ip in net for net in INSIDE)


def _int(value: str) -> int:
    return int(value) if value.isdigit() else 0


class _Flows:
    def __init__(self) -> None:
        self.fields = DEFAULT
        self.records = 0
        self.missing: set[str] = set()
        self.skipped: dict[str, int] = defaultdict(int)             # interface -> intervals with records skipped
        self.nodata = 0
        self.account = ""
        # (interface, address, port) -> what came in from outside, and what went back
        self.reached: dict[tuple[str, str, int], dict] = {}

    def line(self, text: str) -> None:
        tokens = text.split()
        if not tokens:
            return
        if _header(tokens):
            self.fields = tokens
            self.missing |= {name for name in NEEDED if name not in tokens}
            return
        if len(tokens) != len(self.fields):
            return                                                  # not a record of this format: not guessed at
        r = dict(zip(self.fields, tokens))
        self.records += 1
        interface = r.get("interface-id", "-")
        if not self.account and r.get("account-id", "-").isdigit():
            self.account = r["account-id"]
        status = r.get("log-status", "OK")
        if status == "SKIPDATA":
            self.skipped[interface] += 1
            return
        if status == "NODATA":
            self.nodata += 1
            return
        if self.missing or r.get("protocol", "6") != "6":           # the AI services here are TCP services
            return
        src_inside, dst_inside = _inside(r["srcaddr"]), _inside(r["dstaddr"])
        sport, dport = _int(r["srcport"]), _int(r["dstport"])
        flags = _int(r["tcp-flags"]) if "tcp-flags" in r else None
        direction = r.get("flow-direction", "-")
        if src_inside is False and dst_inside and dport in AI_PORTS and direction != "egress":
            if flags is not None and flags & ACK and flags & SYN:
                return                  # a SYN-ACK coming in: the workload opened that connection itself
            if flags is None and sport < 1024:
                return                  # no flags to tell: the answer of a server (its port) to the workload
            seen = self._seen(interface, r["dstaddr"], dport, r)
            way = seen["accepted"] if r["action"] == "ACCEPT" else seen["refused"]
            if len(way) < MAX_SOURCES or r["srcaddr"] in way:
                way[r["srcaddr"]] = way.get(r["srcaddr"], 0) + 1
            if r["action"] == "ACCEPT":
                seen["bytes_in"] += _int(r.get("bytes", "0"))
                seen["opened"] |= bool(flags is not None and flags & SYN)
                start = _int(r.get("start", "0"))
                seen["first"] = min(seen["first"] or start, start) if start else seen["first"]
                seen["last"] = max(seen["last"], _int(r.get("end", "0")))
        elif src_inside and dst_inside is False and sport in AI_PORTS and direction != "ingress" and r["action"] == "ACCEPT":
            if flags is not None and flags & SYN and not flags & ACK:
                return                  # a SYN going out: the workload opened that connection itself
            seen = self._seen(interface, r["srcaddr"], sport, r)
            if len(seen["answered"]) < MAX_SOURCES or r["dstaddr"] in seen["answered"]:
                seen["answered"][r["dstaddr"]] = seen["answered"].get(r["dstaddr"], 0) + 1
            seen["bytes_out"] += _int(r.get("bytes", "0"))
            seen["syn_ack"] |= bool(flags is not None and flags & SYN and flags & ACK)

    def _seen(self, interface: str, address: str, port: int, r: dict) -> dict:
        key = (interface, address, port)
        if key not in self.reached:
            self.reached[key] = {"accepted": {}, "refused": {}, "answered": {}, "bytes_in": 0, "bytes_out": 0,
                                 "opened": False, "syn_ack": False, "first": 0, "last": 0,
                                 "instance": r.get("instance-id", "-"), "network": r.get("vpc-id", "-"),
                                 "account": r.get("account-id", "")}
        return self.reached[key]


def parse_file(path: str | Path) -> list[Finding]:
    flows = _Flows()
    for line in _lines(Path(path)):
        flows.line(line)
    return _findings(flows)


def parse_dir(path: str | Path) -> list[Finding]:
    """Every log file of the folder, read together: the way in and the way back are often in different files."""
    flows = _Flows()
    for file in _logs.files(path):
        flows.fields = DEFAULT                 # each file says its own format in its first line, or has the default
        for line in _lines(file):
            flows.line(line)
    return _findings(flows)


def parse(data) -> list[Finding]:
    flows = _Flows()
    for message in _messages(data):
        flows.line(message)
    return _findings(flows)


def _some(values, limit: int = 4) -> str:
    values = sorted(values)
    return ", ".join(values[:limit]) + (f" and {len(values) - limit} more" if len(values) > limit else "")


def _findings(flows: _Flows) -> list[Finding]:
    out: list[Finding] = []
    if flows.missing:
        out.append(Finding(
            source=SOURCE, rule_id="not-tested:flow-fields", severity=Severity.INFO, resource="vpc-flow-log",
            cloud="aws", category="network",
            title=f"VPC Flow Logs: this custom format has no {', '.join(sorted(flows.missing))}: the flows were not judged",
            description="The first line of the files names the fields of a custom format. Without the addresses, "
                        "the ports and the action of a flow, nothing can be said of who reached what.",
            remediation="Add these fields to the flow log's format, or use the default format. tcp-flags and "
                        "flow-direction are worth adding too: they say who opened a connection.",
            references=[AWS_DOC], tags=[*TAGS, "not-tested"]))
        return out
    for (interface, address, port), seen in sorted(flows.reached.items()):
        if not seen["accepted"]:
            continue                                # refused attempts alone: the network did its job
        service = AI_PORTS[port]
        talked = sorted(set(seen["accepted"]) & set(seen["answered"]))
        both_ways = bool(talked)
        proof = seen["opened"] and seen["syn_ack"]
        where = interface + (f", {seen['instance']}" if seen["instance"] not in ("-", "") else "")
        if both_ways:
            title = f"{service} on {address}:{port} talked with {len(talked)} address(es) outside the network ({interface})"
            how = ("Records go both ways between the port and these addresses: the service answered them."
                   + (" The flags show connections opened from outside (SYN) and accepted by the service (SYN-ACK)."
                      if proof else " This format has no tcp-flags field: which side opened is told from the ports."))
        else:
            title = (f"The network let {len(seen['accepted'])} address(es) outside it reach {service} on "
                     f"{address}:{port} ({interface})")
            how = ("The way in was accepted by the security group and the network ACL. No answer of the service to "
                   "these addresses is in these records: it may not listen there, or the way back is in files that "
                   "were not given.")
        out.append(Finding(
            source=SOURCE, rule_id="flow-ai-service-reached-from-internet", cloud="aws", category="network",
            severity=Severity.HIGH if both_ways else Severity.MEDIUM, resource=f"{interface}/{address}:{port}",
            location=seen["network"] if seen["network"] not in ("-", "") else "", title=title,
            account=seen["account"] if seen["account"].isdigit() else "",
            description=f"{how} {service} is meant to be called from inside: most of these services have no "
                        "authentication of their own, so whoever reaches the port runs models, reads what is stored "
                        "or executes code, depending on the service. The port is the service's usual one: check "
                        "what listens on it. A service published through a load balancer shows the balancer's "
                        "address, not the client's, and is not seen here.",
            remediation="Close the port to the internet (security group, network ACL) and reach the service through "
                        "a private network or an authenticating proxy. Then look at what these addresses did: the "
                        "service's own logs, and for a model server the models it now holds.",
            evidence=f"{where}: {sum(seen['accepted'].values())} flow record(s) accepted from "
                     f"{_some(seen['accepted'])} ({seen['bytes_in']} bytes in"
                     + (f", {seen['bytes_out']} bytes back to {_some(talked)}" if both_ways else "") + ")"
                     + (f"; {sum(seen['refused'].values())} refused from {len(seen['refused'])} address(es)"
                        if seen["refused"] else ""),
            references=[AWS_DOC], tags=[*TAGS, "exposure"],
            raw={"service": service, "accepted_from": len(seen["accepted"]), "answered": len(talked),
                 "refused_from": len(seen["refused"]), "tcp_flags_proof": proof, "first": seen["first"],
                 "last": seen["last"]}))
    if flows.skipped:
        out.append(Finding(
            source=SOURCE, rule_id="not-tested:flow-skipped", severity=Severity.INFO, resource="vpc-flow-log",
            cloud="aws", category="network", location=flows.account, account=flows.account,
            title=f"VPC Flow Logs: records were skipped in {sum(flows.skipped.values())} interval(s) on "
                  f"{len(flows.skipped)} interface(s)",
            description="AWS marks an interval SKIPDATA when some of its records were not written (an internal "
                        "capacity constraint, or an internal error). What happened on these interfaces then is not "
                        "in the logs: no finding on them is not a clean result for those intervals.",
            evidence=f"interfaces: {_some(flows.skipped)}", references=[AWS_DOC], tags=[*TAGS, "not-tested"]))
    return out

