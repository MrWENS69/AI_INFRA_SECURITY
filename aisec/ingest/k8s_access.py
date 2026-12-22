"""How ``aisec recon k8s`` reached the cluster, when it says something about the cluster's safety.

The collector does what kubectl does with a kubeconfig that sets ``insecure-skip-tls-verify`` (or an ``http://``
server): it does not check who answers. It records it (``api_not_verified``), and that is a finding: the same
kubeconfig is what people and pipelines use against that cluster.
"""
from __future__ import annotations

from aisec.core.models import Finding, Severity
from aisec.ingest.k8s_admission import _kubernetes


def parse(inv: dict) -> list[Finding]:
    k8s = _kubernetes(inv)
    state = (k8s or {}).get("api_not_verified")
    if not state:
        return []
    cluster, why, token = k8s.get("cluster", ""), state.get("why", ""), bool(state.get("token"))
    sent = ("The kubeconfig authenticates with a bearer token: it is given to whoever answers at that address, and it "
            "opens the cluster with the rights of its owner." if token else
            "The kubeconfig authenticates with a client certificate, whose key is not disclosed; what is read from "
            "the cluster can still be forged by whoever answers.")
    return [Finding(
        source="recon-k8s", rule_id="k8s-api-certificate-not-verified", severity=Severity.HIGH if token else Severity.MEDIUM,
        category="k8s", resource="kubeconfig", location=cluster, cloud="kubernetes",
        title="The identity of the Kubernetes API server is not checked"
              + (": its bearer token goes to whoever answers" if token else ""),
        description=f"{why[:1].upper() + why[1:]}. {sent} This inventory, and the paths and findings made of it, "
                    "describe a server whose identity was not checked.",
        remediation="Put the CA of the cluster in the kubeconfig (certificate-authority-data) and remove "
                    "insecure-skip-tls-verify; use an https server address. If the token was used on a network you do "
                    "not control, rotate it.",
        tags=["kubernetes", "kubeconfig", "tls"], raw={**state, "cluster": cluster})]
