"""AI workloads in an ``aisec recon k8s`` inventory: Ray, Jupyter, MLflow, model servers and vector databases that
the internet (or any pod of the cluster) can reach. See aisec.ai.workloads for how they are recognized."""
from __future__ import annotations

from aisec.ai import workloads as ai_workloads
from aisec.core.models import Finding, Severity
from aisec.paths import INTERNET, build_graph, netpol

EXPOSED = {  # risk -> (rule, severity)
    "code-execution": ("k8s-ai-code-exec-exposed", Severity.CRITICAL),
    "model-registry": ("k8s-ai-model-registry-exposed", Severity.CRITICAL),
    "model-server": ("k8s-ai-model-server-exposed", Severity.HIGH),
    "vector-db": ("k8s-ai-vector-db-exposed", Severity.HIGH),
    "gpu": ("k8s-ai-gpu-exposed", Severity.MEDIUM),
}
INTERNAL = {"code-execution", "model-registry"}  # worth a finding even when only the cluster reaches them
# how the workload is started (aisec.collectors.kubernetes.recon._ai_flags): (rule, severity, severity when the
# internet reaches the pod, what it means, the fix)
FLAGS = {
    "trust-remote-code": ("k8s-ai-trust-remote-code", Severity.HIGH, Severity.HIGH,
                          "the model server runs with --trust-remote-code: the model repository's Python files run in "
                          "the pod at load time, with its service-account token and its data",
                          "Use a model that needs no custom code, or pin --revision to a reviewed commit."),
    "model-api-without-key": ("k8s-ai-model-api-without-key", Severity.MEDIUM, Severity.HIGH,
                              "vLLM serves its OpenAI-compatible API without --api-key: whoever reaches the pod uses "
                              "the model (and its GPUs)",
                              "Start vLLM with --api-key (from a Secret, as VLLM_API_KEY) and admit only its clients "
                              "with a NetworkPolicy."),
    "jupyter-without-token": ("k8s-ai-jupyter-without-token", Severity.HIGH, Severity.CRITICAL,
                              "Jupyter is started with an empty token: whoever reaches the pod runs code in it",
                              "Remove the empty token setting (Jupyter then generates one) or put JupyterHub with "
                              "authentication in front."),
    "ollama-all-interfaces": ("k8s-ai-ollama-open", Severity.LOW, Severity.HIGH,
                              "Ollama listens on every interface and has no authentication: whoever reaches the pod "
                              "runs, pulls and deletes models",
                              "Admit only Ollama's clients with a NetworkPolicy, or put an authenticating proxy in "
                              "front."),
    "ray-dashboard-all-interfaces": ("k8s-ai-ray-dashboard-open", Severity.MEDIUM, Severity.CRITICAL,
                                     "the Ray dashboard listens on every interface: its jobs API runs commands on the "
                                     "cluster for whoever reaches it",
                                     "Turn Ray's token authentication on, and admit only its clients with a "
                                     "NetworkPolicy."),
}


def _sentence(text: str) -> str:
    """Capitalise the first word, but leave a name such as vLLM as it is."""
    return text[:1].upper() + text[1:] if text[1:2].islower() else text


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
    flagged = {pid for pid, p in pods.items() if p.get("ai_flags")}
    if not found and not flagged:
        return []
    g = build_graph(inv)
    entry = {e.dst: e for e in g.edges if e.src == INTERNET and e.dst.startswith("k8s-svc:")}
    reached: dict[str, list] = {}  # pod -> [(internet -> service edge, service -> pod edge)]
    for e in g.edges:
        if e.src in entry and (e.dst in found or e.dst in flagged):
            reached.setdefault(e.dst, []).append((entry[e.src], e))
    cluster = k8s.get("cluster", "")
    out: list[Finding] = []
    for pid in sorted(flagged):
        p, who = pods[pid], f"{pods[pid]['namespace']}/{pods[pid]['name']}"
        public = pid in reached
        for flag in p["ai_flags"]:
            if flag not in FLAGS:
                continue
            rule, sev, sev_public, what, fix = FLAGS[flag]
            out.append(Finding(
                source="recon-k8s", rule_id=rule, severity=sev_public if public else sev, category="k8s",
                resource=f"pod {who}", location=cluster, cloud="kubernetes", public=public,
                title=f"{_sentence(what.split(':')[0])}: pod {who}"
                      + (" (reachable from the internet)" if public else ""),
                description=f"In pod {who} ({', '.join(p.get('images', []))}), {what}."
                            + (" A service publishes the pod to the internet." if public else ""),
                remediation=fix, tags=["ai-workload", "kubernetes", flag],
                raw={"flag": flag, "images": p.get("images", []), "cluster": cluster}))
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
