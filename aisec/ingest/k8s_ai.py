"""AI workloads in an ``aisec recon k8s`` inventory: Ray, Jupyter, MLflow, model servers and vector databases that
the internet (or any pod of the cluster) can reach. See aisec.ai.workloads for how they are recognized."""
from __future__ import annotations

from aisec.ai import workloads as ai_workloads
from aisec.core.models import Finding, Severity
from aisec.paths import netpol
from aisec.paths.graph import INTERNET, build_graph

EXPOSED = {  # risk -> (rule, severity)
    "code-execution": ("k8s-ai-code-exec-exposed", Severity.CRITICAL),
    "model-registry": ("k8s-ai-model-registry-exposed", Severity.CRITICAL),
    "model-server": ("k8s-ai-model-server-exposed", Severity.HIGH),
    "vector-db": ("k8s-ai-vector-db-exposed", Severity.HIGH),
    "gpu": ("k8s-ai-gpu-exposed", Severity.MEDIUM),
}
INTERNAL = {"code-execution", "model-registry"}  # worth a finding even when only the cluster reaches them


def _kubernetes(inv: dict) -> dict | None:
    if inv.get("cloud") == "kubernetes":
        return inv
    return next((i for i in inv.get("parts", []) if i.get("cloud") == "kubernetes"), None)


def parse(inv: dict) -> list[Finding]:
    k8s = _kubernetes(inv)
    if not k8s:
        return []
    pods = {f"pod:{p['namespace']}/{p['name']}": p for p in k8s.get("pods", [])}
    found = {pid: w for pid, p in pods.items() if (w := ai_workloads.classify(p))}
    if not found:
        return []
    g = build_graph(inv)
    entry = {e.dst: e for e in g.edges if e.src == INTERNET and e.dst.startswith("k8s-svc:")}
    reached: dict[str, list] = {}  # pod -> [(internet -> service edge, service -> pod edge)]
    for e in g.edges:
        if e.src in entry and e.dst in found:
            reached.setdefault(e.dst, []).append((entry[e.src], e))
    cluster = k8s.get("cluster", "")
    out: list[Finding] = []
    for pid, w in sorted(found.items()):
        p = pods[pid]
        who = f"{p['namespace']}/{p['name']}"
        images = ", ".join(p.get("images", []))
        gpu = f" It requests {p['gpu']} GPU(s)." if p.get("gpu") and w.risk != "gpu" else ""
        common = dict(source="recon-k8s", resource=f"pod {who}", location=cluster, cloud="kubernetes",
                      tags=["ai-workload", w.key, "kubernetes"])
        if pid in reached:
            first, second = reached[pid][0]
            svc = first.dst.split(":", 1)[1]
            how = first.technique.removeprefix("exposed Kubernetes service ").strip("()")
            rule, sev = EXPOSED[w.risk]
            out.append(Finding(
                rule_id=rule, severity=sev, category="network", public=True,
                title=f"{w.name} reachable from the internet: pod {who} (service {svc}, {how})",
                description=f"{w.why[0].upper()}{w.why[1:]}. The pod runs {images} and service {svc} publishes it "
                            f"({how}).{gpu}",
                remediation=f"{first.fix}. Keep {w.name} behind authentication (SSO proxy, API key) and a "
                            "NetworkPolicy that only admits its clients.",
                raw={"workload": w.key, "risk": w.risk, "service": svc, "images": p.get("images", []),
                     "gpu": p.get("gpu", 0), "cluster": cluster,
                     "edges": [{"from": e.src, "to": e.dst, "technique": e.technique, "fix": e.fix,
                                **({"remedy": e.remedy} if e.remedy else {})} for e in (first, second)]},
                **common))
        elif w.risk in INTERNAL and not netpol.ingress_isolated(k8s, p):
            out.append(Finding(
                rule_id="k8s-ai-code-exec-unisolated" if w.risk == "code-execution" else "k8s-ai-model-registry-unisolated",
                severity=Severity.MEDIUM, category="network",
                title=f"{w.name} reachable from every pod of the cluster: pod {who}",
                description=f"{w.why[0].upper()}{w.why[1:]}. No enforced NetworkPolicy isolates pod {who} ({images}): "
                            f"one compromised pod anywhere in the cluster can use it.{gpu}",
                remediation=f"Add a NetworkPolicy that only admits the clients of {w.name} (and check that the CNI "
                            "enforces it), and turn its authentication on.",
                raw={"workload": w.key, "risk": w.risk, "images": p.get("images", []), "gpu": p.get("gpu", 0),
                     "cluster": cluster},
                **common))
    return out
