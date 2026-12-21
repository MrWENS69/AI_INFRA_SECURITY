"""Kubescape (``kubescape scan ... --format json``) -> findings: Kubernetes posture against NSA / CIS / MITRE.

One finding per failed control and resource, so a resource that is a step of an attack path is recognized (its
``k8s <kind> <namespace>/<name>`` resource matches the graph's keys) and raised in triage. Severity follows
Kubescape's score factor (1-3 low, 4-6 medium, 7-8 high, 9-10 critical). Recorded fixture: Kubescape 4.0.23, NSA
framework, on aisec's Kubernetes lab.

    kubescape scan framework nsa,cis-v1.10.0 --keep-local --format json --output out/kubescape.json
    aisec run -i out/kubescape.json
"""
from __future__ import annotations

from typing import Any

from aisec.core.models import Finding, Severity

MAX_PER_CONTROL = 200  # a control failing on thousands of resources is reported for the first 200


def detect(data: Any) -> bool:
    return isinstance(data, dict) and isinstance(data.get("summaryDetails"), dict) \
        and isinstance(data.get("results"), list) and ("clusterName" in data or "reportGUID" in data)


def _severity(factor: Any) -> Severity:
    try:
        f = float(factor)
    except (TypeError, ValueError):
        return Severity.MEDIUM
    return Severity.CRITICAL if f >= 9 else Severity.HIGH if f >= 7 else Severity.MEDIUM if f >= 4 else Severity.LOW


def _name(resource_id: str, obj: dict) -> str:
    md = obj.get("metadata") or {}
    parts = resource_id.strip("/").split("/")
    kind = obj.get("kind") or (parts[-2] if len(parts) >= 2 else "object")
    name = obj.get("name") or md.get("name") or resource_id.rsplit("/", 1)[-1]
    ns = obj.get("namespace") or md.get("namespace") or ""
    return f"k8s {kind} {ns + '/' if ns else ''}{name}"


def parse(data: dict) -> list[Finding]:
    controls = (data.get("summaryDetails") or {}).get("controls") or {}
    objects = {r.get("resourceID"): r.get("object") or {} for r in data.get("resources") or []}
    cluster = str(data.get("clusterName") or "cluster")
    counts: dict[str, int] = {}
    out = []
    for r in data.get("results") or []:
        rid = str(r.get("resourceID", ""))
        for c in r.get("controls") or []:
            if (c.get("status") or {}).get("status") != "failed":
                continue
            cid = str(c.get("controlID", ""))
            counts[cid] = counts.get(cid, 0) + 1
            if counts[cid] > MAX_PER_CONTROL:
                continue
            meta = controls.get(cid) or {}
            name = str(c.get("name") or meta.get("name") or cid)
            resource = _name(rid, objects.get(rid) or {})
            category = (meta.get("category") or {}).get("name", "")
            url = f"https://hub.armosec.io/docs/{cid.lower()}"
            out.append(Finding(
                source="kubescape", rule_id=f"kubescape-{cid}", title=f"{name}: {resource.removeprefix('k8s ')}",
                severity=_severity(meta.get("scoreFactor")), resource=resource, location=f"cluster {cluster}",
                category="k8s", cloud="kubernetes",
                description=f"Kubescape control {cid} ({name}{', ' + category if category else ''}) fails on "
                            f"{resource.removeprefix('k8s ')}. See {url} for the check and the fix.",
                references=[url], tags=["kubernetes", "posture"],
                raw={"control": cid, "resource_id": rid, "score_factor": meta.get("scoreFactor")},
            ))
    return out
