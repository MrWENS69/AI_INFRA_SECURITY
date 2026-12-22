"""KubeHound (DataDog) attack paths -> findings.

KubeHound builds a graph of a cluster and has no file export; ``scripts/kubehound_export.py`` asks its Gremlin
endpoint for the paths to critical assets and writes them as JSON (``format: kubehound-paths``): each path is a
list of elements, vertices (Endpoint, Container, Pod, Identity, PermissionSet, Volume, Node) and the attacks
between them (ENDPOINT_EXPLOIT, IDENTITY_ASSUME, POD_EXEC, CE_PRIV_MOUNT, TOKEN_STEAL...).

    kubehound backend up && kubehound dump local /tmp/kh -y && kubehound ingest local /tmp/kh/<cluster>/<file>.tar.gz
    uv run --no-project --with gremlinpython==3.7.3 python scripts/kubehound_export.py --out out/kubehound-paths.json
    aisec run -i out/kubehound-paths.json

One finding per starting point: its shortest path to a critical asset, and how many critical assets it reaches.
A built-in identity that simply holds its default role (``system:masters`` is ``cluster-admin``) is left out.
Vertices are named as aisec names them (``shop/storefront``), so a finding on a pod or a service account that is
also on one of aisec's own attack paths is tagged with it in the same run. The parser was written from an export
of the kind lab cluster (tests/fixtures/kubehound/).
"""
from __future__ import annotations

from aisec.core.models import Finding, Severity

FORMAT = "kubehound-paths"
REFERENCE = "https://kubehound.io/reference/attacks/{}/"
# EndpointExposureType in KubeHound's source (pkg/kubehound/models/shared/constants.go). On the kind lab every
# Kubernetes Service comes out as 3, a ClusterIP one included, and container ports as 1 or 2: the value says how
# KubeHound found the endpoint, not that the internet reaches it. aisec's own graph decides that.
EXPOSURE = {0: "none", 1: "container port", 2: "node IP", 3: "service", 4: "public"}
SERVICE = 3


def detect(data) -> bool:
    return isinstance(data, dict) and data.get("format") == FORMAT


def _one(value):
    """A property value: the exporter writes plain values, the graph itself stores lists of one."""
    return value[0] if isinstance(value, list) and len(value) == 1 else value


def _props(element: dict) -> dict:
    return {k: _one(v) for k, v in (element.get("properties") or {}).items()}


def describe(vertex: dict) -> str:
    """A vertex as aisec names things: ``pod shop/storefront``, ``service account shop/storefront``..."""
    p, label = _props(vertex), vertex.get("label", "")
    ns, name = str(p.get("namespace") or ""), str(p.get("name") or "")
    where = f"{ns}/{name}" if ns else name
    if label == "Container":
        return f"container {name} of pod {ns}/{p.get('pod')}"
    if label == "Pod":
        return f"pod {where}"
    if label == "Identity":
        kind = str(p.get("type") or "identity")
        return f"{'service account' if kind == 'ServiceAccount' else kind.lower()} {where}"
    if label == "Endpoint":
        target = f"{ns}/{p.get('serviceEndpoint')}" if p.get("serviceEndpoint") else where
        exposure = EXPOSURE.get(p.get("exposure"), str(p.get("exposure")))
        return f"endpoint {target} port {p.get('port')} ({exposure})" if p.get("exposure", 0) >= SERVICE else \
            f"port {p.get('port')} of {ns}/{str(name).split('::')[1] if str(name).count('::') >= 2 else name} ({exposure})"
    if label == "PermissionSet":
        return f"role {p.get('role') or name}" + (f" in {ns}" if ns else "") + (f" (binding {p['roleBinding']})"
                                                                               if p.get("roleBinding") else "")
    if label == "Volume":
        return f"volume {name} ({p.get('type')}{' ' + str(p['sourcePath']) if p.get('sourcePath') else ''}) of {ns}"
    return f"{label.lower()} {where}"


def node_id(vertex: dict) -> str | None:
    """The node of aisec's Kubernetes graph this vertex is, when there is one."""
    p, label = _props(vertex), vertex.get("label", "")
    ns, name = p.get("namespace") or "", p.get("name") or ""
    if label == "Pod":
        return f"pod:{ns}/{name}"
    if label == "Container":
        return f"pod:{ns}/{p.get('pod')}"
    if label == "Identity" and p.get("type") == "ServiceAccount":
        return f"sa:{ns}/{name}"
    if label == "Endpoint" and p.get("serviceEndpoint") and p.get("exposure", 0) >= SERVICE:
        return f"k8s-svc:{ns}/{p['serviceEndpoint']}"   # below that, serviceEndpoint is a port name, not a Service
    if label == "Node":
        return "node:cluster"
    return None


def mapped(elements: list[dict]) -> list[str]:
    """The path as aisec graph nodes, in order, without repeats (a pod and its container are one node)."""
    out: list[str] = []
    for vertex in elements[0::2]:
        nid = node_id(vertex)
        if nid and (not out or out[-1] != nid):
            out.append(nid)
    return out


def confirms(elements: list[dict], path: list[str]) -> bool:
    """Does this KubeHound path go through every node of an aisec attack path, in the same order? Only a path made
    of services, pods, service accounts and the node can be confirmed (the internet aside): KubeHound has no
    vertex for a secret or for aisec's admin node, so a path that ends there is not."""
    wanted = [n for n in path if n != "internet"]
    if len(wanted) < 2 or any(n.split(":", 1)[0] not in ("pod", "sa", "k8s-svc", "node") for n in wanted):
        return False
    seen = iter(mapped(elements))
    return all(any(n == m for m in seen) for n in wanted)


def _built_in(name: str, namespace: str = "") -> bool:
    return name.startswith(("system:", "kubeadm:")) or namespace == "kube-system" or name == "kube-apiserver-kubelet-client"


def _expected(elements: list[dict]) -> bool:
    """A built-in identity that holds its own default role (system:masters is cluster-admin, a kube-system
    controller has its controller role): true on every cluster, and nothing to fix."""
    start, end = _props(elements[0]), _props(elements[-1])
    name = str(start.get("name") or "")
    binding = str(end.get("roleBinding") or end.get("name") or "")
    return (elements[0].get("label") == "Identity" and len(elements) == 3
            and _built_in(name, str(start.get("namespace") or ""))
            and (_built_in(binding) or (name, binding) == ("system:masters", "cluster-admin")))


def _start_key(vertex: dict) -> tuple:
    p = _props(vertex)
    return (vertex.get("label", ""), str(p.get("namespace") or ""), str(p.get("pod") or ""), str(p.get("name") or ""))


def parse(data: dict) -> list[Finding]:
    by_start: dict[tuple, list[list[dict]]] = {}
    for path in data.get("paths") or []:
        elements = path.get("elements") or []
        if len(elements) >= 3 and len(elements) % 2 == 1:
            by_start.setdefault(_start_key(elements[0]), []).append(elements)
    out: list[Finding] = []
    for key in sorted(by_start):
        paths = sorted((p for p in by_start[key] if not _expected(p)), key=len)
        if not paths:
            continue
        elements = paths[0]
        start, end = elements[0], elements[-1]
        sp = _props(start)
        steps, attacks = [], []
        for i in range(0, len(elements) - 2, 2):
            edge = elements[i + 1]
            technique = _props(edge).get("attckTechniqueID")
            attacks.append(edge.get("label", ""))
            steps.append(f"{i // 2 + 1}. {describe(elements[i])} -> {describe(elements[i + 2])}: {edge.get('label', '')}"
                         + (f" (ATT&CK {technique})" if technique else ""))
        targets = sorted({describe(p[-1]) for p in paths})
        # an endpoint or a container is a foothold (a request, code execution); an identity has to be held already,
        # and a built-in one (a kube-system controller) is the cluster's own. Whether the internet reaches the
        # start is not something this export says: nothing is marked public here.
        severity = Severity.HIGH
        if start.get("label") == "Identity":
            severity = Severity.LOW if _built_in(str(sp.get("name") or ""), str(sp.get("namespace") or "")) else Severity.MEDIUM
        cluster = str(sp.get("cluster") or "")
        ids = mapped(elements)
        out.append(Finding(
            source="kubehound", rule_id="kubehound-critical-path",
            title=f"KubeHound: {describe(start)} reaches {describe(end)} in {len(attacks)} "
                  f"step{'s' if len(attacks) > 1 else ''}"
                  + (f" (and {len(targets) - 1} other critical asset{'s' if len(targets) > 2 else ''})"
                     if len(targets) > 1 else ""),
            severity=severity, resource=describe(start),
            location=(f"{cluster}: " if cluster else "") + " -> ".join(ids or [describe(start), describe(end)]),
            category="attack-path", description="\n".join(steps),
            remediation="Break the chain at any step: each attack is described in KubeHound's reference with its "
                        "prerequisites and defences.",
            cloud="kubernetes",
            references=[REFERENCE.format(a) for a in dict.fromkeys(attacks) if a][:4],
            tags=["attack-path", "kubehound"],
            raw={"attacks": attacks, "path": ids, "critical_assets": targets[:50], "cluster": cluster,
                 "attack_techniques": sorted({t for e in elements[1::2] if (t := _props(e).get("attckTechniqueID"))})}))
    return out
