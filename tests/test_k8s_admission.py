"""Admission control that does not do what its objects suggest: what the collector records
(aisec.collectors.kubernetes.admission.issues) and the findings made of it (aisec.ingest.k8s_admission)."""
import json

from test_k8s_paths import FakeApi, _policy, _Resp, _validating

from aisec import ingest
from aisec.collectors.kubernetes import admission
from aisec.core.models import Severity
from aisec.ingest import k8s_admission
from aisec.remediations.proposals import RemediationAgent

GATEKEEPER = [{"kind": "K8sPSPPrivilegedContainer", "name": "no-priv", "enforcement_action": "deny", "match": {}, "parameters": {}},
              {"kind": "K8sPSPHostNamespace", "name": "no-host-ns", "enforcement_action": "dryrun", "match": {}, "parameters": {}}]


def _namespaced(name: str, namespace: str, action: str) -> dict:
    return {"apiVersion": "kyverno.io/v1", "kind": "Policy", "metadata": {"name": name, "namespace": namespace},
            "spec": {"rules": [{"name": "r", "validate": {"failureAction": action, "pattern": {}}}]}}


def test_what_the_collector_records():
    healthy = {"kyverno_webhook": True, "kyverno_version": "1.20.0", "kyverno_policies": _validating("Deny")}
    assert admission.issues(healthy) == [] and admission.issues({}) == []
    # kyverno.io policies on Kyverno 1.20 or later: no longer run. Named, with those that were written to reject
    legacy = {"kyverno_webhook": True, "kyverno_version": "1.20.0",
              "kyverno_policies": [_policy("Enforce"), _namespaced("audit-only", "shop", "Audit")]}
    assert admission.issues(legacy) == [{"code": "kyverno-legacy-not-run", "version": "1.20.0",
                                         "policies": ["high-priority-security", "shop/audit-only"],
                                         "enforced": ["high-priority-security"]}]
    # ... and what is left to judge is the policies of the type that runs
    assert [i["code"] for i in admission.issues({**legacy, "kyverno_policies": [_policy("Enforce"), *_validating("Audit")]})] == [
        "kyverno-legacy-not-run", "kyverno-audit-only"]
    assert [i["code"] for i in admission.issues({**legacy, "kyverno_policies": [_policy("Enforce"), *_validating("Deny")]})] == [
        "kyverno-legacy-not-run"]
    # Kyverno 1.19 and older runs them; a version that was not read decides nothing
    assert admission.issues({**legacy, "kyverno_version": "1.19.4", "kyverno_policies": [_policy("Enforce")]}) == []
    assert admission.issues({**legacy, "kyverno_version": "", "kyverno_policies": [_policy("Enforce")]}) == []
    # policies and no webhook of the engine: nothing calls them (both Kyverno policy types go through the same one)
    for pols in ([_policy("Enforce")], _validating("Deny")):
        got = admission.issues({"kyverno_webhook": False, "kyverno_version": "1.19.4", "kyverno_policies": pols})
        assert [i["code"] for i in got] == ["kyverno-webhook-missing"] and got[0]["enforced"] == got[0]["policies"]
    # all in Audit: they are called and none rejects
    assert admission.issues({"kyverno_webhook": True, "kyverno_policies": _validating("Audit")}) == [
        {"code": "kyverno-audit-only", "policies": sorted(p["metadata"]["name"] for p in _validating("Audit"))}]
    # Gatekeeper constraints and no Gatekeeper webhook
    assert admission.issues({"gatekeeper_constraints": GATEKEEPER, "gatekeeper_webhook": True}) == []
    assert admission.issues({"gatekeeper_constraints": GATEKEEPER}) == [{
        "code": "gatekeeper-webhook-missing", "constraints": ["K8sPSPHostNamespace/no-host-ns", "K8sPSPPrivilegedContainer/no-priv"],
        "enforced": ["K8sPSPPrivilegedContainer/no-priv"]}]


def _inventory(**state) -> dict:
    inv = {"format": "aisec-inventory/1", "cloud": "kubernetes", "cluster": "lab.example.com:6443", **state}
    inv["admission_issues"] = admission.issues(inv)
    return inv


def test_findings_say_what_was_lost_and_name_the_objects(tmp_path):
    from aisec.paths import FORMAT

    inv = _inventory(kyverno_webhook=True, kyverno_version="1.20.0", gatekeeper_constraints=GATEKEEPER,
                     kyverno_policies=[_policy("Enforce"), _namespaced("audit-only", "shop", "Audit"), *_validating("Audit")])
    inv["format"] = FORMAT
    found = {f.rule_id: f for f in k8s_admission.parse(inv)}
    assert set(found) == {"k8s-kyverno-policies-not-run", "k8s-kyverno-audit-only", "k8s-gatekeeper-webhook-missing"}
    assert all(f.source == "recon-k8s" and f.category == "k8s" and f.cloud == "kubernetes"
               and f.location == "lab.example.com:6443" and f.remediation for f in found.values())
    not_run = found["k8s-kyverno-policies-not-run"]
    assert not_run.severity == Severity.HIGH
    assert not_run.title == "Kyverno 1.20.0 no longer runs the 2 kyverno.io policies of the cluster"
    assert "high-priority-security, shop/audit-only" in not_run.description
    assert "1 of them was in Enforce mode: what they rejected is admitted now" in not_run.description
    assert "ValidatingPolicy" in not_run.remediation
    assert found["k8s-kyverno-audit-only"].severity == Severity.LOW and "only report: none rejects" in found["k8s-kyverno-audit-only"].title
    gatekeeper = found["k8s-gatekeeper-webhook-missing"]
    assert gatekeeper.severity == Severity.HIGH and "2 Gatekeeper constraints are installed and nothing calls them" in gatekeeper.title
    assert "1 constraint has the deny action" in gatekeeper.description
    # only reports were lost: lower. One policy: singular
    audit = _inventory(kyverno_webhook=True, kyverno_version="1.21.0", kyverno_policies=[_policy("Audit")])
    (lost,) = k8s_admission.parse(audit)
    assert lost.severity == Severity.MEDIUM and lost.title == "Kyverno 1.21.0 no longer runs the 1 kyverno.io policy of the cluster"
    assert "They were in Audit mode: their reports stopped" in lost.description
    (missing,) = k8s_admission.parse(_inventory(kyverno_webhook=False, kyverno_policies=_validating("Deny")))
    assert missing.rule_id == "k8s-kyverno-webhook-missing" and missing.severity == Severity.HIGH
    assert "10 Kyverno policies are installed and nothing calls them" in missing.title
    assert "kyverno-resource-validating-webhook-cfg" in missing.description and "10 policies are written to reject" in missing.description
    # a long list is cut, and says by how much
    many = _inventory(kyverno_webhook=True, kyverno_version="1.20.0",
                      kyverno_policies=[_namespaced(f"p{i:02}", "shop", "Audit") for i in range(11)])
    assert "shop/p07 and 3 more" in k8s_admission.parse(many)[0].description
    # the inventory format runs the check, the catalog has the fix, and it is a process (nothing applied by aisec)
    (tmp_path / "inv.json").write_text(json.dumps(inv))
    rules = [f.rule_id for f in ingest.load_file(tmp_path / "inv.json")]
    assert rules.count("k8s-kyverno-policies-not-run") == 1 and rules.count("k8s-gatekeeper-webhook-missing") == 1
    proposal = RemediationAgent().propose(not_run)
    assert proposal.policy_kind == "process" and "k8s-kyverno-policies-not-run" in proposal.title
    assert not proposal.destructive


def test_inventories_without_the_entries_give_nothing():
    # written before the collector recorded them, another cloud, a combined inventory, a healthy cluster
    assert k8s_admission.parse({"cloud": "kubernetes", "kyverno_policies": [_policy("Enforce")], "kyverno_version": "1.20.0"}) == []
    assert k8s_admission.parse({"cloud": "aws"}) == [] and k8s_admission.parse({}) == []
    assert k8s_admission.parse(_inventory(kyverno_webhook=True, kyverno_version="1.20.0", kyverno_policies=_validating("Deny"))) == []
    part = _inventory(kyverno_webhook=False, kyverno_policies=[_policy("Enforce")])
    assert [f.rule_id for f in k8s_admission.parse({"cloud": "combined", "parts": [{"cloud": "aws"}, part]})] == ["k8s-kyverno-webhook-missing"]
    # an entry this version does not know is left aside
    assert k8s_admission.parse({"cloud": "kubernetes", "admission_issues": [{"code": "something-newer"}]}) == []


def test_the_collector_reads_both_policy_types_and_the_kyverno_version(capsys):
    from aisec.collectors.kubernetes.recon import K8sRecon

    class Api(FakeApi):
        def get(self, url, params=None, timeout=None, verify=None, headers=None):
            if url.endswith("/apis/policies.kyverno.io/v1/validatingpolicies"):
                return _Resp({"items": [{"metadata": {"name": p["metadata"]["name"], "uid": "x"}, "spec": p["spec"]}
                                        for p in _validating("Audit")[:2]]})
            if url.endswith("/apis/policies.kyverno.io/v1/namespacedvalidatingpolicies"):
                return _Resp({"items": [{"metadata": {"name": "team-rule", "namespace": "shop"},
                                         "spec": {"validationActions": ["Audit"]}}]})
            if url.endswith("/apis/kyverno.io/v1/clusterpolicies"):
                return _Resp({"items": [_policy("Enforce")]})
            if url.endswith("/api/v1/pods"):
                return _Resp({"items": [{"metadata": {"namespace": "kyverno", "name": "kyverno-admission-controller-0"},
                                         "spec": {"containers": [{"name": "kyverno", "image": "ghcr.io/kyverno/kyverno:v1.20.0"}],
                                                  "initContainers": [{"name": "pre", "image": "ghcr.io/kyverno/kyvernopre:v1.20.0"}]}}]})
            if url.endswith("validatingwebhookconfigurations"):
                return _Resp({"items": [{"metadata": {"name": "kyverno-resource-validating-webhook-cfg"}}]})
            return super().get(url, params, timeout, verify, headers)

    inv = K8sRecon(api="http://127.0.0.1:8001", session=Api()).collect()
    assert inv["kyverno_version"] == "1.20.0" and inv["kyverno_webhook"]
    kinds = [(p["apiVersion"], p["kind"], admission._name(p)) for p in inv["kyverno_policies"]]
    assert kinds == [("kyverno.io/v1", "ClusterPolicy", "high-priority-security"),
                     ("policies.kyverno.io/v1", "ValidatingPolicy", "disallow-privileged"),
                     ("policies.kyverno.io/v1", "ValidatingPolicy", "disallow-privilege-escalation"),
                     ("policies.kyverno.io/v1", "NamespacedValidatingPolicy", "shop/team-rule")]
    assert all(set(p["metadata"]) <= {"name", "namespace"} for p in inv["kyverno_policies"])     # nothing else is kept
    assert [i["code"] for i in inv["admission_issues"]] == ["kyverno-legacy-not-run", "kyverno-audit-only"]
    assert inv["admission"] == {} and any("They stop nothing" in n for n in inv["admission_notes"])
    assert [f.rule_id for f in k8s_admission.parse(inv)] == ["k8s-kyverno-policies-not-run", "k8s-kyverno-audit-only"]
    # a cluster with none of these objects: no policy, no version, no issue
    plain = K8sRecon(api="http://127.0.0.1:8001", session=FakeApi()).collect()
    assert plain["kyverno_policies"] == [] and plain["kyverno_version"] == "" and plain["admission_issues"] == []
