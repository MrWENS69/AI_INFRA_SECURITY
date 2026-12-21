"""``aisec scan network`` inventory -> findings: ports that really answer, and where they disagree with the cloud."""
from __future__ import annotations

from typing import Any

from aisec.core.models import Finding, Severity

FORMAT = "aisec-network-inventory"
# service -> (severity on a public address, why); other open ports are informational
RISKY = {
    "docker": (Severity.CRITICAL, "the Docker API without TLS gives root on the host"),
    "etcd": (Severity.CRITICAL, "etcd holds every Kubernetes secret"),
    "redis": (Severity.CRITICAL, "Redis answers without a password by default and can write files"),
    "kubelet": (Severity.HIGH, "the kubelet API can run commands in pods when anonymous auth is on"),
    "telnet": (Severity.HIGH, "telnet sends passwords in clear"),
    "rdp": (Severity.HIGH, "RDP is a top target for password guessing and wormable CVEs"),
    "vnc": (Severity.HIGH, "VNC is often left without a password"),
    "smb": (Severity.HIGH, "SMB on the internet is how ransomware worms spread"),
    "mysql": (Severity.HIGH, "a database port open to the internet"),
    "postgresql": (Severity.HIGH, "a database port open to the internet"),
    "mssql": (Severity.HIGH, "a database port open to the internet"),
    "oracle": (Severity.HIGH, "a database port open to the internet"),
    "mongodb": (Severity.HIGH, "MongoDB has been ransomed by the thousand when open"),
    "elasticsearch": (Severity.HIGH, "Elasticsearch without authentication leaks and deletes indices"),
    "memcached": (Severity.HIGH, "memcached is used for DDoS amplification and leaks cached data"),
    "ollama": (Severity.HIGH, "anyone can run, pull and delete models"),
    "jupyter": (Severity.HIGH, "a notebook server runs code"),
    "nfs": (Severity.HIGH, "NFS exports can expose file systems"),
    "ssh": (Severity.MEDIUM, "SSH on the internet: password guessing unless keys only"),
    "ftp": (Severity.MEDIUM, "FTP sends passwords in clear"),
    "kubernetes-api": (Severity.MEDIUM, "the Kubernetes API is reachable: check anonymous access"),
    "rabbitmq-ui": (Severity.MEDIUM, "an admin UI on the internet"),
    "kibana": (Severity.MEDIUM, "an admin UI on the internet"),
    "prometheus": (Severity.MEDIUM, "metrics and targets readable by anyone"),
    "gradio": (Severity.MEDIUM, "an AI demo UI on the internet"),
    "streamlit": (Severity.MEDIUM, "an AI demo UI on the internet"),
    "qdrant": (Severity.HIGH, "a vector database without authentication"),
    "milvus": (Severity.HIGH, "a vector database without authentication"),
}


def detect(data: Any) -> bool:
    return isinstance(data, dict) and data.get("format") == FORMAT


def parse(inv: dict) -> list[Finding]:
    from aisec.ingest import web  # same layer: turn a fingerprinted HTTP port into web/AI-service findings

    out: list[Finding] = []
    for h in inv.get("hosts", []):
        for p in h.get("open", []):
            fp = p.get("web")
            if fp:  # aisec recon net fingerprinted this HTTP(S) port
                out += web.parse({"format": web.FORMAT, "url": fp.get("url") or f"http://{h['ip']}:{p['port']}/",
                                  "ai_endpoints": fp.get("ai_endpoints") or [], "cms": fp.get("cms") or {},
                                  "exposed": fp.get("exposed") or []})
            sev, why = RISKY.get(p["service"], (Severity.INFO, "an open port"))
            if not h.get("public") and sev > Severity.LOW:
                sev = Severity(sev - 1)  # a private or loopback address: one step lower
            banner = f" (banner: {p['banner']})" if p.get("banner") else ""
            ai = p["service"] in ("ollama", "jupyter", "gradio", "streamlit", "qdrant", "milvus")
            out.append(Finding(
                source="scan-network", rule_id=f"net-open-{p['service']}",
                title=f"{p['service']} answers on {h['ip']}:{p['port']}", severity=sev,
                resource=f"host {h['ip']}", location=f"{h['ip']}:{p['port']}", category="network",
                description=f"TCP {p['port']} accepts connections{banner}: {why}. Close it, or allow only known "
                            "sources (firewall / security group).",
                public=bool(h.get("public")), evidence=p.get("banner", ""), tags=["network"] + (["ai"] if ai else []),
            ))
    for d in inv.get("discrepancies", []):
        out.append(Finding(
            source="scan-network", rule_id="net-port-not-in-cloud-inventory",
            title=f"{d['service']} answers on {d['ip']}:{d['port']} ({d['name'] or d['instance']}) though its security "
                  "groups do not open it",
            severity=Severity.HIGH, resource=d["instance"], location=f"{d['ip']}:{d['port']}", category="network",
            description=(f"The scan reached TCP {d['port']} on the public address of {d['instance']}, but the "
                         f"security groups in the inventory ({', '.join(d['security_groups'])}) do not open it to the "
                         "internet. Either the inventory is stale, another device answers for this address, or a "
                         "rule outside the security groups (NACL, host firewall off, load balancer) lets it in: the "
                         "attack paths now use what answers."),
            public=True, tags=["network", "discrepancy"],
        ))
    return out
