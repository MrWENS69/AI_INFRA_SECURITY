"""Network discovery (``aisec scan network``, collector kind ``scan-network``): which TCP ports really answer.

Attack paths use what the cloud APIs say is open; a scan of the authorized ranges shows what actually answers
(forgotten hosts, on-premise servers, home labs) and where the two disagree.

- TCP connect only (no raw packets, no root), a fixed port list, bounded concurrency and rate, short timeouts.
- Banners are read passively from services that talk first (SSH, FTP, SMTP, MySQL, Redis errors...): nothing is
  sent after the connection opens.
- Every target goes through the scope guard (``aisec.core.scope.check_network``): loopback and lab names by
  default, anything else listed in ``scope`` (hosts or CIDR ranges) and confirmed with ``--authorized``; ranges
  above ``max_hosts`` are refused.
- With a cloud inventory (``aisec recon aws``), open ports on an instance's public address that its security groups
  do not open to the internet are reported as discrepancies, and the observed ports are added to a copy of the
  inventory, so ``aisec paths`` uses what answers, not only what the configuration says.
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import re
import time
from pathlib import Path

from aisec.collectors.base import SCOPE_KEYS, Context, as_list, register
from aisec.core.inventory import write_inventory
from aisec.core.scope import check_network

FORMAT = "aisec-network-inventory"
SERVICES = {21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 110: "pop3", 111: "rpcbind",
            135: "msrpc", 139: "netbios", 143: "imap", 443: "https", 445: "smb", 465: "smtps", 587: "submission",
            993: "imaps", 995: "pop3s", 1433: "mssql", 1521: "oracle", 2049: "nfs", 2375: "docker", 2376: "docker-tls",
            2379: "etcd", 3000: "http-dev", 3306: "mysql", 3389: "rdp", 5000: "http-dev", 5432: "postgresql",
            5601: "kibana", 5672: "amqp", 5900: "vnc", 6379: "redis", 6443: "kubernetes-api", 7860: "gradio",
            8000: "http-alt", 8080: "http-alt", 8443: "https-alt", 8501: "streamlit", 8888: "jupyter",
            9000: "http-alt", 9090: "prometheus", 9200: "elasticsearch", 10250: "kubelet", 11211: "memcached",
            11434: "ollama", 15672: "rabbitmq-ui", 19530: "milvus", 27017: "mongodb", 6333: "qdrant"}
DEFAULT_PORTS = sorted(SERVICES)
# open ports worth fingerprinting over HTTP(S) (aisec recon net hands these to the web/AI-service fingerprinters)
HTTPS_PORTS = {443, 8443}
HTTP_PORTS = {80, 3000, 5000, 5601, 6333, 7860, 8000, 8080, 8265, 8501, 8888, 9000, 9090, 9200, 11434} | HTTPS_PORTS
MAX_BANNER = 256


def parse_ports(spec: str | list | None) -> list[int]:
    """"22,80,8000-8010" -> ports; empty -> the default list (common services, admin and AI ports)."""
    if not spec:
        return list(DEFAULT_PORTS)
    out: set[int] = set()
    for part in (spec if isinstance(spec, list) else str(spec).split(",")):
        part = str(part).strip()
        if re.fullmatch(r"\d+-\d+", part):
            lo, hi = map(int, part.split("-"))
            if hi - lo > 10000:
                raise ValueError(f"port range {part} is too wide")
            out |= set(range(lo, hi + 1))
        elif part.isdigit():
            out.add(int(part))
        elif part:
            raise ValueError(f"not a port: {part!r}")
    if not out or min(out) < 1 or max(out) > 65535:
        raise ValueError("ports must be between 1 and 65535")
    return sorted(out)


async def _probe(ip: str, port: int, timeout: float, banner_wait: float) -> dict | None:
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
    except (OSError, asyncio.TimeoutError):
        return None
    banner = b""
    try:
        banner = await asyncio.wait_for(reader.read(MAX_BANNER), banner_wait)
    except (OSError, asyncio.TimeoutError):
        pass
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass
    text = banner.decode("utf-8", "replace").split("\n")[0].strip()
    text = re.sub(r"[^\x20-\x7e]", "", text)[:120]
    return {"port": port, "service": SERVICES.get(port, "unknown"), "banner": text}


async def _scan(ips: list[str], ports: list[int], concurrency: int, rate: float, timeout: float,
                banner_wait: float) -> dict[str, list[dict]]:
    sem = asyncio.Semaphore(concurrency)
    found: dict[str, list[dict]] = {}
    interval = 1.0 / rate if rate > 0 else 0.0

    async def one(i: int, ip: str, port: int) -> None:
        async with sem:
            if interval:
                await asyncio.sleep(interval * (i % concurrency))  # spread the first connections
            hit = await _probe(ip, port, timeout, banner_wait)
            if hit:
                found.setdefault(ip, []).append(hit)

    jobs = [(ip, port) for ip in ips for port in ports]
    for start in range(0, len(jobs), concurrency):  # batches: at most ``concurrency`` connections in flight
        batch = jobs[start:start + concurrency]
        t0 = time.monotonic()
        await asyncio.gather(*(one(i, ip, port) for i, (ip, port) in enumerate(batch)))
        if interval:
            await asyncio.sleep(max(0.0, len(batch) * interval - (time.monotonic() - t0)))
    return {ip: sorted(v, key=lambda h: h["port"]) for ip, v in found.items()}


def _sg_open_ports(cloud: dict, groups: list[str]) -> set[int]:
    """Ports the security groups open to the internet (0.0.0.0/0 or ::/0)."""
    out: set[int] = set()
    by_id = {g["id"]: g for g in cloud.get("security_groups", [])}
    for gid in groups:
        for rule in (by_id.get(gid) or {}).get("ingress", []):
            if set(rule.get("cidrs") or []) & {"0.0.0.0/0", "::/0"}:
                lo, hi = rule.get("from"), rule.get("to")
                if rule.get("proto") in ("-1", "all") or lo is None:
                    return set(range(1, 65536))
                out |= set(range(int(lo), int(hi if hi is not None else lo) + 1))
    return out


def discrepancies(hosts: list[dict], cloud: dict) -> list[dict]:
    """Open ports on an instance's public address that its security groups do not open to the internet."""
    by_ip = {i["public_ip"]: i for i in cloud.get("instances", []) if i.get("public_ip")}
    out = []
    for h in hosts:
        inst = by_ip.get(h["ip"])
        if not inst:
            continue
        allowed = _sg_open_ports(cloud, inst.get("security_groups", []))
        for p in h["open"]:
            if p["port"] not in allowed:
                out.append({"ip": h["ip"], "port": p["port"], "service": p["service"], "instance": inst["id"],
                            "name": inst.get("name", ""), "security_groups": inst.get("security_groups", [])})
    return out


def observed(cloud: dict, hosts: list[dict]) -> dict:
    """A copy of the cloud inventory with ``observed_open``: instance id -> ports that answered on its public address
    although no security group opens them (the attack graph adds those moves)."""
    copy = json.loads(json.dumps(cloud))
    extra: dict[str, list[int]] = {}
    for d in discrepancies(hosts, cloud):
        extra.setdefault(d["instance"], []).append(d["port"])
    copy["observed_open"] = {k: sorted(v) for k, v in extra.items()}
    return copy


class NetworkScan:
    def __init__(self, targets: list[str], ports: list[int] | None = None, scope: tuple[str, ...] = (),
                 authorized: bool = False, concurrency: int = 64, rate: float = 200.0, timeout: float = 1.5,
                 banner_wait: float = 1.0, max_hosts: int = 1024):
        self.ports = ports or list(DEFAULT_PORTS)
        self.ips: list[str] = []
        for target in targets:  # every target is checked before the first packet
            self.ips += [ip for ip in check_network(target, scope, authorized, max_hosts) if ip not in self.ips]
        if len(self.ips) > max_hosts:
            raise ValueError(f"{len(self.ips)} addresses in total (limit {max_hosts})")
        self.targets, self.concurrency, self.rate = list(targets), max(1, concurrency), rate
        self.timeout, self.banner_wait = timeout, banner_wait

    def scan(self, cloud: dict | None = None) -> dict:
        found = asyncio.run(_scan(self.ips, self.ports, self.concurrency, self.rate, self.timeout, self.banner_wait))
        hosts = [{"ip": ip, "public": not (ipaddress.ip_address(ip).is_private or ipaddress.ip_address(ip).is_loopback),
                  "open": found[ip]} for ip in self.ips if ip in found]
        inv = {"format": FORMAT, "collected_at": int(time.time()), "targets": self.targets,
               "scanned": {"addresses": len(self.ips), "ports": len(self.ports)}, "hosts": hosts}
        if cloud is not None:
            inv["discrepancies"] = discrepancies(hosts, cloud)
        return inv


@register("scan-network", keys=SCOPE_KEYS | {"targets", "ports", "cloud_inventory", "max_hosts"})
def scheduled(spec: dict, ctx: Context) -> Path:
    """``scan-network``: TCP connect scan of ``targets`` (addresses, CIDR ranges, host names) on ``ports``; ranges
    that are not lab hosts must be in ``scope`` with ``authorized: true``."""
    scope = tuple(ctx.scope) + tuple(as_list(spec.get("scope")))
    cloud = json.loads(Path(spec["cloud_inventory"]).read_text()) if spec.get("cloud_inventory") else None
    inv = NetworkScan(as_list(spec.get("targets")), parse_ports(spec.get("ports")), scope,
                      bool(spec.get("authorized")), max_hosts=int(spec.get("max_hosts", 1024))).scan(cloud)
    write_inventory(ctx.out, inv, indent=None)
    return ctx.out
