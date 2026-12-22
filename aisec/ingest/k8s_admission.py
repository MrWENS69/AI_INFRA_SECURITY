"""Admission control that does not do what its objects suggest, in an ``aisec recon k8s`` inventory.

The collector writes what it read as ``admission_issues`` (``aisec.collectors.kubernetes.admission.issues``): Kyverno
policies of a type the cluster's Kyverno no longer runs, policies or constraints that no webhook calls, policies
that only report. Each is a statement about objects that were read; an inventory written before these entries
existed gives no finding.
"""
from __future__ import annotations

from aisec.core.models import Finding, Severity

MIGRATE = ("Rewrite them as ValidatingPolicy objects (policies.kyverno.io/v1), check with `kyverno apply` that they "
           "reject what the old ones rejected, then delete the kyverno.io ones.")


def _kubernetes(inv: dict) -> dict | None:
    if inv.get("cloud") == "kubernetes":
        return inv
    return next((i for i in inv.get("parts", []) if i.get("cloud") == "kubernetes"), None)


def _some(names: list[str], limit: int = 8) -> str:
    return ", ".join(names[:limit]) + (f" and {len(names) - limit} more" if len(names) > limit else "")


def _count(n: int, one: str, many: str) -> str:
    return f"{n} {one if n == 1 else many}"


def parse(inv: dict) -> list[Finding]:
    k8s = _kubernetes(inv)
    if not k8s:
        return []
    cluster = k8s.get("cluster", "")
    out: list[Finding] = []

    def add(rule: str, severity: Severity, title: str, description: str, fix: str, issue: dict) -> None:
        out.append(Finding(source="recon-k8s", rule_id=rule, severity=severity, category="k8s", resource="admission control",
                           location=cluster, cloud="kubernetes", title=title, description=description, remediation=fix,
                           tags=["kubernetes", "admission"], raw={**issue, "cluster": cluster}))

    for issue in k8s.get("admission_issues") or []:
        code = issue.get("code")
        if code == "kyverno-legacy-not-run":
            names, enforced, version = issue.get("policies") or [], issue.get("enforced") or [], issue.get("version", "")
            lost = (f"{_count(len(enforced), 'of them was', 'of them were')} in Enforce mode: what they rejected is "
                    "admitted now" if enforced else "They were in Audit mode: their reports stopped")
            add("k8s-kyverno-policies-not-run", Severity.HIGH if enforced else Severity.MEDIUM,
                f"Kyverno {version} no longer runs the {_count(len(names), 'kyverno.io policy', 'kyverno.io policies')} "
                "of the cluster",
                f"The cluster runs Kyverno {version} and has {_count(len(names), 'policy', 'policies')} of the "
                f"kyverno.io API group (ClusterPolicy, Policy): {_some(names)}. From 1.20 Kyverno no longer runs that "
                f"policy type. {lost}.", MIGRATE, issue)
        elif code == "kyverno-webhook-missing":
            names, enforced = issue.get("policies") or [], issue.get("enforced") or []
            add("k8s-kyverno-webhook-missing", Severity.HIGH if enforced else Severity.MEDIUM,
                f"{_count(len(names), 'Kyverno policy is', 'Kyverno policies are')} installed and nothing calls "
                f"{'it' if len(names) == 1 else 'them'}: no Kyverno resource webhook",
                f"The cluster has {_count(len(names), 'Kyverno policy', 'Kyverno policies')} ({_some(names)}) and no "
                "ValidatingWebhookConfiguration named kyverno-resource-validating-webhook-cfg, the object through which "
                "the API server asks Kyverno. No pod is checked at admission"
                + (f"; {_count(len(enforced), 'policy is', 'policies are')} written to reject." if enforced else "."),
                "Check that the Kyverno admission controller runs and can write its webhook configuration (its "
                "pods, its RBAC, whoever deleted the object); Kyverno recreates the object when it is healthy.", issue)
        elif code == "gatekeeper-webhook-missing":
            names, enforced = issue.get("constraints") or [], issue.get("enforced") or []
            add("k8s-gatekeeper-webhook-missing", Severity.HIGH if enforced else Severity.MEDIUM,
                f"{_count(len(names), 'Gatekeeper constraint is', 'Gatekeeper constraints are')} installed and "
                f"nothing calls {'it' if len(names) == 1 else 'them'}: no Gatekeeper validating webhook",
                f"The cluster has {_count(len(names), 'Gatekeeper constraint', 'Gatekeeper constraints')} "
                f"({_some(names)}) and no ValidatingWebhookConfiguration of Gatekeeper. No pod is checked at admission"
                + (f"; {_count(len(enforced), 'constraint has', 'constraints have')} the deny action." if enforced else "."),
                "Check that Gatekeeper runs and that its ValidatingWebhookConfiguration exists (a chart installed "
                "with the webhook disabled only audits).", issue)
        elif code == "gatekeeper-fails-open":
            enforced = issue.get("enforced") or []
            add("k8s-gatekeeper-fails-open", Severity.MEDIUM,
                "Gatekeeper's webhook fails open: when it does not answer, what its "
                f"{_count(len(enforced), 'deny constraint rejects', 'deny constraints reject')} is admitted",
                f"The webhook {_some(issue.get('webhooks') or [])} has failurePolicy: Ignore, the default of Gatekeeper's "
                f"install: when Gatekeeper is down, slow or unreachable, the API server admits the request. "
                f"{_count(len(enforced), 'constraint has', 'constraints have')} the deny action ({_some(enforced)}). "
                "Whoever can make Gatekeeper unavailable gets past them; its audit reports the objects afterwards.",
                "Set failurePolicy: Fail on validation.gatekeeper.sh once Gatekeeper runs with several replicas and the "
                "namespaces the control plane needs are exempt (Gatekeeper's documentation, Failing closed: the "
                "availability of the control plane then depends on the webhook).", issue)
        elif code == "kyverno-fails-open":
            enforced = issue.get("enforced") or []
            which = (f"{_count(len(enforced), 'policy that rejects is', 'policies that reject are')} behind it: "
                     f"{_some(enforced)}" if enforced else "Policies that reject are behind it")
            add("k8s-kyverno-fails-open", Severity.MEDIUM,
                "Kyverno policies fail open: when Kyverno does not answer, what "
                + (f"{_count(len(enforced), 'policy rejects', 'policies reject')}" if enforced else "they reject")
                + " is admitted",
                f"The webhook {issue.get('webhook', '')} has failurePolicy: Ignore: when Kyverno is down, slow or "
                f"unreachable, the API server admits the request. {which}. Whoever can make Kyverno unavailable gets "
                "past them.",
                "Set failurePolicy: Fail on these policies (the default) once Kyverno's admission controller runs with "
                "several replicas; keep Ignore only for policies whose failure must never block the cluster.", issue)
        elif code == "kyverno-audit-only":
            names = issue.get("policies") or []
            add("k8s-kyverno-audit-only", Severity.LOW,
                f"The {_count(len(names), 'Kyverno policy', 'Kyverno policies')} of the cluster only "
                f"{'reports' if len(names) == 1 else 'report'}: none rejects",
                f"{_some(names)}: in Audit mode, a pod that breaks a policy is admitted and written to a policy "
                "report. Pod Security Admission or Gatekeeper may still reject it: see the admission lines of the "
                "inventory for the namespaces that are protected.",
                "Read the policy reports, fix or except what they list, then switch the policies to reject "
                "(validationActions: [Deny] on a ValidatingPolicy, failureAction: Enforce on a ClusterPolicy).", issue)
    return out
