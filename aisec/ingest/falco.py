"""Falco runtime alerts: ``json_output: true`` lines, or the payloads Falcosidekick forwards to a webhook.

Posture checks say what could happen; Falco says what is happening. Alerts of the same rule on the same workload
become one finding (count, first and last time). Only what identifies the activity is kept: rule, priority, tags,
the workload (pod, container, image, host), the process name and path, the user, the event type and the file or
connection. The ``output`` sentence and the command lines are dropped: a command line can carry a password
(``mysql -pS3cret``, ``curl -H "Authorization: ..."``).

A pod is reported as ``k8s pod <namespace>/<name>`` and a container with its image, so alerts on a workload that
is a step of an attack path are tagged by ``aisec.paths.graph.annotate`` and raised in triage.
"""
from __future__ import annotations

from typing import Any

from aisec.core.models import Finding, Severity

PRIORITIES = {"emergency": Severity.CRITICAL, "alert": Severity.CRITICAL, "critical": Severity.CRITICAL,
              "error": Severity.HIGH, "warning": Severity.MEDIUM, "notice": Severity.LOW,
              "informational": Severity.INFO, "info": Severity.INFO, "debug": Severity.INFO}
KEEP = ("proc.name", "proc.exepath", "proc.pname", "user.name", "user.uid", "evt.type", "fd.name", "fd.sip",
        "fd.sport", "container.privileged")
MAX_VALUE = 200


def _alert(a: Any) -> bool:
    return isinstance(a, dict) and "rule" in a and "priority" in a and ("output_fields" in a or "output" in a)


def detect(data: Any) -> bool:
    if isinstance(data, dict):
        return _alert(data)
    return isinstance(data, list) and bool(data) and _alert(data[0])


def _value(v: Any) -> Any:
    if v is None or v == "<NA>":
        return None
    return v[:MAX_VALUE] if isinstance(v, str) else v


def _workload(o: dict, hostname: str) -> tuple[str, str, str]:
    """(resource, location, category) of the alert."""
    ns, pod = _value(o.get("k8s.ns.name")), _value(o.get("k8s.pod.name"))
    repo, tag = _value(o.get("container.image.repository")), _value(o.get("container.image.tag"))
    image = f"{repo}:{tag}" if repo and tag else (repo or "")
    cid, cname = _value(o.get("container.id")), _value(o.get("container.name"))
    if ns and pod:
        return f"k8s pod {ns}/{pod}", image or f"node {hostname}", "runtime"
    if cid and cid != "host":
        return f"container {cname or cid}", image or f"host {hostname}", "runtime"
    return f"host {hostname}", hostname, "runtime"


def parse(data: Any) -> list[Finding]:
    alerts = [data] if isinstance(data, dict) else [a for a in data if _alert(a)]
    groups: dict[tuple[str, str], dict] = {}
    for a in alerts:
        o = a.get("output_fields") or {}
        hostname = str(a.get("hostname") or "unknown")
        resource, location, category = _workload(o, hostname)
        g = groups.setdefault((a["rule"], resource), {"alert": a, "location": location, "category": category,
                                                      "count": 0, "times": [], "seen": {}})
        g["count"] += 1
        if a.get("time"):
            g["times"].append(str(a["time"]))
        for k in KEEP:
            v = _value(o.get(k))
            if v is not None and v != "":
                g["seen"].setdefault(k, [])
                if v not in g["seen"][k] and len(g["seen"][k]) < 5:
                    g["seen"][k].append(v)
    out = []
    for (rule, resource), g in groups.items():
        a = g["alert"]
        sev = PRIORITIES.get(str(a.get("priority", "")).lower(), Severity.MEDIUM)
        tags = [str(t) for t in a.get("tags") or []]
        mitre = sorted(t for t in tags if t.startswith("T") and t[1:5].isdigit())
        seen = g["seen"]
        what = ", ".join(f"{k}={'/'.join(map(str, v))}" for k, v in seen.items())
        times = sorted(g["times"])
        when = f"{times[0]} .. {times[-1]}" if len(times) > 1 else (times[0] if times else "")
        out.append(Finding(
            source="falco", rule_id=f"falco:{rule}", title=f"Falco: {rule} ({resource})", severity=sev,
            resource=resource, location=g["location"], category=g["category"], cloud="",
            description=(f"{g['count']} alert(s) at runtime{(' ' + when) if when else ''} ({a.get('source', 'syscall')} "
                         f"source, priority {a.get('priority')}). {what}. Investigate before changing anything: "
                         "the workload may be compromised."),
            tags=["runtime", "falco", *mitre, *(t for t in tags if t.startswith("mitre_"))],
            raw={"rule": rule, "priority": a.get("priority"), "count": g["count"], "first": times[0] if times else "",
                 "last": times[-1] if times else "", "fields": seen, "tags": tags, "hostname": a.get("hostname")}))
    return out


def link_kubernetes(findings: list[Finding], inventories: list[dict]) -> int:
    """Attach the cluster (and whether its CNI enforces NetworkPolicies) to alerts on pods found in exactly one
    Kubernetes inventory of the same cycle: what a quarantine plan needs. Returns how many were linked."""
    clusters = [part for inv in inventories for part in (inv, *inv.get("parts", []))
                if isinstance(part, dict) and part.get("cloud") == "kubernetes"]
    linked = 0
    for f in findings:
        if f.source != "falco" or not f.resource.startswith("k8s pod "):
            continue
        ns, _, pod = f.resource[len("k8s pod "):].partition("/")
        homes = [c for c in clusters if any(p.get("namespace") == ns and p.get("name") == pod
                                            for p in c.get("pods", []))]
        if len(homes) == 1:
            f.raw["k8s"] = {"cluster": homes[0].get("cluster", ""), "namespace": ns, "pod": pod,
                            "enforcer": homes[0].get("network_policy_enforcer") or ""}
            linked += 1
    return linked

