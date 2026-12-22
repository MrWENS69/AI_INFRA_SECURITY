"""Admission control that does not do what its objects suggest: what the collector records
(aisec.collectors.kubernetes.admission.issues) and the findings made of it (aisec.ingest.k8s_admission)."""
import json

from conftest import FIXTURES
from test_k8s_paths import FakeApi, _policy, _Resp, _validating

from aisec import ingest
from aisec.collectors.kubernetes import admission
from aisec.core.models import Severity
from aisec.ingest import k8s_admission
from aisec.paths import FORMAT, build_graph
from aisec.paths import kyverno as exclusions
from aisec.paths.kyverno import glob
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


# ------------------------------------------------------------------ #303: what Kyverno leaves out, whatever its policies say
DEFAULTS = json.loads((FIXTURES / "kyverno" / "default-config.json").read_text())      # from Kyverno's install manifest
SELECTOR = json.loads(DEFAULTS["webhooks"])["namespaceSelector"]
NAMESPACES = [{"name": n, "labels": {}} for n in ("default", "kube-node-lease", "kube-public", "kube-system", "kyverno", "shop")]


def _webhook(selector=None, pods=True, objects=None) -> dict:
    return {"name": "vpol.validate.kyverno.svc-fail", "namespace_selector": SELECTOR if selector is None else selector,
            "object_selector": objects or {}, "pods": pods, "failure_policy": "Fail"}


def _cluster(**state) -> dict:
    return {"namespaces": NAMESPACES, "kyverno_webhook": True, "kyverno_webhooks": [_webhook()], "kyverno_namespace": "kyverno",
            "kyverno_config": {"namespace": "kyverno", "resource_filters": DEFAULTS["resourceFilters"],
                               "exclude_groups": DEFAULTS["excludeGroups"]}, **state}


def test_resource_filters_are_read_as_kyverno_reads_them():
    filters = admission.resource_filters(DEFAULTS["resourceFilters"])
    assert len(filters) == 104 and filters[:3] == [("*/*", "kyverno", "*"), ("Event", "*", "*"), ("*/*", "kube-system", "*")]
    assert {ns: admission.filtered_pods(filters, ns) for ns in ("kyverno", "kube-system", "kube-public", "kube-node-lease", "default", "shop")} == {
        "kyverno": "[*/*,kyverno,*]", "kube-system": "[*/*,kube-system,*]", "kube-public": "[*/*,kube-public,*]",
        "kube-node-lease": "[*/*,kube-node-lease,*]", "default": "", "shop": ""}
    # the kind field: kind, version/kind, group/version/kind, and subresources, which are not the pod itself
    assert admission._kind_selector("Pod") == ("*", "*", "Pod", "") and admission._kind_selector("*/*") == ("*", "*", "*", "*")
    assert admission._kind_selector("Node/?*") == ("*", "*", "Node", "?*") and admission._kind_selector("v1/Pod") == ("*", "v1", "Pod", "")
    assert admission._kind_selector("apps/v1/Deployment") == ("apps", "v1", "Deployment", "")
    for entry, hit in (("[Pod,shop,*]", True), ("[v1/Pod,shop,*]", True), ("[*,sh*,*]", True), ("[P?d,*,*]", True),
                       ("[Pod/binding,shop,*]", False), ("[Pod/?*,shop,*]", False), ("[apps/v1/Pod,shop,*]", False),
                       ("[v2/Pod,shop,*]", False), ("[ReplicaSet,shop,*]", False), ("[Pod,shop-2,*]", False), ("[Pod]", False)):
        assert bool(admission.filtered_pods(admission.resource_filters(entry), "shop")) is hit, entry
    # a filter by name is a way around: whoever creates the pod chooses its name
    assert admission.filtered_pods(admission.resource_filters("[Event,*,*] [Pod,shop,redis*]"), "shop") == "[Pod,shop,redis*]"
    # Kyverno's wildcards: * any run, ? exactly one, an empty pattern only an empty text; nothing else is special
    assert glob("redis*", "redis-0") and glob("", "") and glob("*", "")
    assert not glob("", "x") and not glob("?*", "") and not glob("a.c", "abc")
    assert admission.resource_filters("") == [] and admission.resource_filters("[] [a,b,c,d] [Pod,shop]") == [("Pod", "shop", "")]


def test_namespaces_kyverno_leaves_out():
    # Kyverno's default configuration: its webhook is not called for kube-system and its own namespace, and its
    # resource filters leave out kube-public and kube-node-lease
    assert admission.kyverno_left_out(_cluster()) == ({
        "kube-system": "its webhook is not called for the pods of that namespace",
        "kyverno": "its webhook is not called for the pods of that namespace",
        "kube-public": "resource filter [*/*,kube-public,*]", "kube-node-lease": "resource filter [*/*,kube-node-lease,*]"}, [])
    # a selector by label, and a webhook that pods are not sent to
    labelled = _cluster(kyverno_webhooks=[_webhook({"matchLabels": {"policy": "on"}})],
                        namespaces=[{"name": "shop", "labels": {"policy": "on"}}, {"name": "dev", "labels": {}}],
                        kyverno_config={"namespace": "kyverno", "resource_filters": ""})
    assert admission.kyverno_left_out(labelled)[0] == {"dev": "its webhook is not called for the pods of that namespace"}
    assert set(admission.kyverno_left_out({**labelled, "kyverno_webhooks": [_webhook({}, pods=False)]})[0]) == {"shop", "dev"}
    assert set(admission.kyverno_left_out({**labelled, "kyverno_webhooks": []})[0]) == {"shop", "dev"}
    # an objectSelector on the webhook: whoever creates the pod chooses its labels, so no namespace is protected by it;
    # unless another policy webhook takes every pod of the namespace
    choosy = _webhook({}, objects={"matchLabels": {"checked": "yes"}})
    assert admission.kyverno_left_out({**labelled, "kyverno_webhooks": [choosy]})[0] == {
        ns: "its webhook is called for the pods an objectSelector selects, and whoever creates the pod chooses its labels"
        for ns in ("shop", "dev")}
    assert admission.kyverno_left_out({**labelled, "kyverno_webhooks": [choosy, _webhook({})]})[0] == {}
    # the ConfigMap was not read: the default filters are assumed, and that is said
    left, notes = admission.kyverno_left_out(_cluster(kyverno_config=None, kyverno_webhooks=[_webhook({})]))
    assert left == {ns: "left out by Kyverno's default resource filters" for ns in ("kube-node-lease", "kube-public", "kube-system", "kyverno")}
    assert len(notes) == 1 and notes[0].startswith("Kyverno's ConfigMap was not read") and "Filters added to them are not known" in notes[0]
    # identities Kyverno does not check, beyond its default (system:nodes): said, not modelled
    exempt = _cluster()
    exempt["kyverno_config"] = {**exempt["kyverno_config"], "exclude_usernames": "ci-bot", "exclude_cluster_roles": "cluster-admin"}
    assert admission.kyverno_left_out(exempt)[1] == [
        "Kyverno does not check the requests of users ci-bot; cluster roles cluster-admin (its ConfigMap): a namespace "
        "counted as protected is not protected from them. The graph keeps the move to the node for the service "
        "accounts among them"]
    # an inventory that does not say (written before these settings were read): nothing is left out, as before
    assert admission.kyverno_left_out({"namespaces": NAMESPACES}) == ({}, [])


def test_a_namespace_kyverno_leaves_out_is_not_counted_as_protected(monkeypatch):
    # the policies reject the escape pods everywhere (what the offline CLI answers: it knows none of these settings)
    monkeypatch.setattr(admission, "find_kyverno", lambda: "kyverno")
    monkeypatch.setattr(admission, "run_kyverno", lambda path, pods, kyverno, namespace_labels=None: {
        p["metadata"]["name"]: {"disallow-privileged", "disallow-host-path", "disallow-host-namespaces"} for p in pods})
    blocked, notes = admission.evaluate(_cluster(kyverno_policies=_validating("Deny"), kyverno_version="1.20.0"))
    assert set(blocked) == {"default", "shop"} and blocked["shop"].startswith("Kyverno: ")
    assert notes == [
        "Kyverno does not check the pods of kube-system, kyverno (its webhook is not called for the pods of that "
        "namespace): not counted as protected, whatever its policies say",
        "Kyverno does not check the pods of kube-node-lease (resource filter [*/*,kube-node-lease,*]): not counted as "
        "protected, whatever its policies say",
        "Kyverno does not check the pods of kube-public (resource filter [*/*,kube-public,*]): not counted as "
        "protected, whatever its policies say"]
    # Pod Security Admission still protects a namespace Kyverno leaves out
    psa = _cluster(kyverno_policies=_validating("Deny"), kyverno_version="1.20.0")
    psa["namespaces"] = [{"name": "kube-system", "labels": {admission.PSA_LABEL: "restricted"}}, {"name": "shop", "labels": {}}]
    blocked, notes = admission.evaluate(psa)
    assert blocked["kube-system"] == "Pod Security 'restricted' enforced" and "shop" in blocked and notes == []
    # a filter by name in a namespace: no longer protected, and the filter is named
    named = _cluster(kyverno_policies=_validating("Deny"), kyverno_version="1.20.0")
    named["kyverno_config"] = {"namespace": "kyverno", "resource_filters": "[Pod,shop,debug-*]"}
    blocked, notes = admission.evaluate(named)
    assert "shop" not in blocked and any("shop (resource filter [Pod,shop,debug-*])" in n for n in notes)


def test_the_collector_reads_what_kyverno_leaves_out():
    from aisec.collectors.kubernetes.recon import K8sRecon, kyverno_service_namespaces, kyverno_webhooks

    rules = [{"apiGroups": [""], "apiVersions": ["v1"], "operations": ["CREATE", "UPDATE"], "resources": ["pods"]}]
    service = {"service": {"namespace": "kyverno", "name": "kyverno-svc"}}
    # the configuration object as a cluster where Kyverno 1.20.0 runs shows it (kind, in CI): next to the webhook of
    # the ValidatingPolicies, one that protects labels: every namespace, every resource, and no policy evaluated
    configurations = [
        {"metadata": {"name": "kyverno-resource-validating-webhook-cfg"}, "webhooks": [
            {"name": "protect-generation-labels.kyverno.svc", "namespaceSelector": {}, "clientConfig": service,
             "objectSelector": {"matchExpressions": [{"key": "generate.kyverno.io/policy-name", "operator": "Exists"}]},
             "rules": [{"apiGroups": ["*"], "apiVersions": ["*"], "operations": ["CREATE", "UPDATE"], "resources": ["*/*"]}]},
            {"name": "vpol.validate.kyverno.svc-fail", "namespaceSelector": SELECTOR, "rules": rules,
             "clientConfig": {**service, "caBundle": "x"}}]},
        {"metadata": {"name": "kyverno-policy-validating-webhook-cfg"}, "webhooks": [
            {"name": "validate-policy.kyverno.svc", "rules": rules, "clientConfig": {"service": {"namespace": "elsewhere"}}}]}]
    # only the webhooks that evaluate policies, and only what decides where they are called
    assert kyverno_webhooks(configurations) == [
        {"name": "vpol.validate.kyverno.svc-fail", "namespace_selector": SELECTOR, "object_selector": {}, "pods": True,
         "failure_policy": "Fail"}]
    assert kyverno_service_namespaces(configurations) == {"kyverno"}
    # the names Kyverno gives them: kyverno.io policies (1.19 and older), ValidatingPolicy, NamespacedValidatingPolicy
    named = [{"metadata": {"name": "kyverno-resource-validating-webhook-cfg"}, "webhooks": [
        {"name": n, "rules": rules} for n in ("validate.kyverno.svc-fail", "validate.kyverno.svc-ignore", "nvpol.validate.kyverno.svc-fail",
                                               "gpol.validate.kyverno.svc-fail", "monitor-webhooks.kyverno.svc")]}]
    assert [w["name"] for w in kyverno_webhooks(named)] == ["validate.kyverno.svc-fail", "validate.kyverno.svc-ignore",
                                                            "nvpol.validate.kyverno.svc-fail"]

    class Api(FakeApi):
        configmap = 200

        def get(self, url, params=None, timeout=None, verify=None, headers=None):
            if url.endswith("/apis/policies.kyverno.io/v1/validatingpolicies"):
                return _Resp({"items": _validating("Deny")})
            if url.endswith("validatingwebhookconfigurations"):
                return _Resp({"items": configurations})
            if url.endswith("/api/v1/namespaces"):
                return _Resp({"items": [{"metadata": {"name": n["name"], "labels": {"kubernetes.io/metadata.name": n["name"]}}}
                                        for n in NAMESPACES]})
            if "/configmaps/" in url:
                self.calls.append((url, headers))
                return _Resp({"data": {**{k: v for k, v in DEFAULTS.items() if not k.startswith("_")}, "defaultRegistry": "docker.io"}}
                             if self.configmap == 200 else {}, self.configmap)
            return super().get(url, params, timeout, verify, headers)

    api = Api()
    inv = K8sRecon(api="http://127.0.0.1:8001", session=api).collect()
    assert [u for u, _ in api.calls if "configmaps" in u] == ["http://127.0.0.1:8001/api/v1/namespaces/kyverno/configmaps/kyverno"]
    assert inv["kyverno_namespace"] == "kyverno" and [w["name"] for w in inv["kyverno_webhooks"]] == ["vpol.validate.kyverno.svc-fail"]
    # of the ConfigMap, only what Kyverno leaves out is kept
    assert inv["kyverno_config"] == {"namespace": "kyverno", "resource_filters": DEFAULTS["resourceFilters"], "exclude_groups": "system:nodes",
                                     "exclude_usernames": "", "exclude_roles": "", "exclude_cluster_roles": ""}
    left, notes = admission.kyverno_left_out(inv)
    assert set(left) == {"kube-system", "kyverno", "kube-public", "kube-node-lease"} and notes == []
    # no right to read the ConfigMap: not read, and the evaluation says what it assumed
    api = Api()
    api.configmap = 403
    denied = K8sRecon(api="http://127.0.0.1:8001", session=api).collect()
    assert denied["kyverno_config"] is None and "kyverno_webhooks" in denied
    assert set(admission.kyverno_left_out(denied)[0]) == {"kube-system", "kyverno", "kube-public", "kube-node-lease"}
    # a cluster without Kyverno: its ConfigMap is not asked for
    api = FakeApi()
    plain = K8sRecon(api="http://127.0.0.1:8001", session=api).collect()
    assert "kyverno_config" not in plain and not any("configmaps" in u for u, _ in api.calls)


# ------------------------------------------------------------------ #304: the identities Kyverno does not check
def _rbac(**config) -> dict:
    """ci/deployer may create pods in `shop`, which Kyverno alone protects."""
    return {
        "format": FORMAT, "cloud": "kubernetes", "namespaces": [{"name": "shop", "labels": {}}, {"name": "ci", "labels": {}}],
        "service_accounts": [{"namespace": "ci", "name": "deployer"}, {"namespace": "shop", "name": "default"}],
        "pods": [], "services": [], "secrets": [],
        "roles": [{"namespace": "shop", "name": "pod-creator", "rules": [{"apiGroups": [""], "resources": ["pods"], "verbs": ["create"]}]}],
        "cluster_roles": [],
        "role_bindings": [{"namespace": "shop", "name": "deployer-creates-pods", "role_ref": {"kind": "Role", "name": "pod-creator"},
                           "subjects": [{"kind": "ServiceAccount", "name": "deployer", "namespace": "ci"}]}],
        "cluster_role_bindings": [],
        "admission": {"shop": "Kyverno: disallow-host-namespaces, disallow-host-path, disallow-privileged"},
        "kyverno_config": {"namespace": "kyverno", "resource_filters": "", "exclude_groups": "system:nodes", **config}}


def _to_node(inv: dict) -> str:
    edges = [e for e in build_graph(inv).edges if e.src == "sa:ci/deployer" and e.dst == "node:cluster"]
    return edges[0].technique if edges else ""


def test_exclusions_are_read_as_kyverno_reads_them():
    assert exclusions.parse_exclusions(" system:nodes , ci-* ,, !ci-audit ,! , ") == (["system:nodes", "ci-*"], ["ci-audit"])
    assert exclusions.parse_exclusions("") == ([], []) and exclusions.parse_exclusions(None) == ([], [])
    inv = _rbac()
    inv["role_bindings"] += [
        # a ClusterRole bound in a namespace counts for the requests of that namespace only
        {"namespace": "shop", "name": "edit-shop", "role_ref": {"kind": "ClusterRole", "name": "edit"},
         "subjects": [{"kind": "ServiceAccount", "name": "deployer", "namespace": "ci"}]},
        {"namespace": "ci", "name": "view-ci", "role_ref": {"kind": "ClusterRole", "name": "view"},
         "subjects": [{"kind": "Group", "name": "system:serviceaccounts:ci"}]},
        # a ServiceAccount subject without a namespace is one of the namespace of the binding
        {"namespace": "ci", "name": "own", "role_ref": {"kind": "Role", "name": "runner"}, "subjects": [{"kind": "ServiceAccount", "name": "deployer"}]},
        {"namespace": "ci", "name": "others", "role_ref": {"kind": "Role", "name": "not-mine"},
         "subjects": [{"kind": "ServiceAccount", "name": "deployer", "namespace": "shop"}, {"kind": "User", "name": "wens"}]}]
    inv["cluster_role_bindings"] = [
        {"namespace": "", "name": "everyone", "role_ref": {"kind": "ClusterRole", "name": "system:basic-user"}, "subjects": [{"kind": "Group", "name": "system:authenticated"}]},
        {"namespace": "", "name": "by-user", "role_ref": {"kind": "ClusterRole", "name": "ci-admin"},
         "subjects": [{"kind": "User", "name": "system:serviceaccount:ci:deployer"}]},
        {"namespace": "", "name": "someone-else", "role_ref": {"kind": "ClusterRole", "name": "cluster-admin"}, "subjects": [{"kind": "User", "name": "wens"}]}]
    user, groups = "system:serviceaccount:ci:deployer", ["system:serviceaccounts", "system:serviceaccounts:ci", "system:authenticated"]
    # a Role counts wherever it is bound, as <namespace>:<name>
    assert exclusions.role_refs(inv, user, groups, "shop") == (["ci:runner", "shop:pod-creator"], ["ci-admin", "edit", "system:basic-user"])
    assert exclusions.role_refs(inv, user, groups, "ci") == (["ci:runner", "shop:pod-creator"], ["ci-admin", "system:basic-user", "view"])


def test_a_service_account_kyverno_does_not_check_keeps_its_way_to_the_node():
    # Kyverno checks it: the namespace is protected, the move is gone
    assert _to_node(_rbac()) == ""
    # each of the four keys, with what matched named on the edge
    for config, why in (({"exclude_usernames": "system:serviceaccount:ci:*"}, "excludeUsernames: system:serviceaccount:ci:*"),
                        ({"exclude_groups": "system:nodes,system:serviceaccounts:ci"}, "excludeGroups: system:serviceaccounts:ci"),
                        ({"exclude_roles": "shop:pod-creator"}, "excludeRoles: shop:pod-creator"),
                        ({"exclude_groups": "system:serviceaccounts"}, "excludeGroups: system:serviceaccounts")):
        assert _to_node(_rbac(**config)) == (
            f"create a privileged / hostPath pod in shop (admission evaluated; Kyverno does not check this identity: {why})"), config
    # a cluster role bound cluster-wide
    bound = _rbac(exclude_cluster_roles="deploy*")
    bound["cluster_role_bindings"] = [{"namespace": "", "name": "b", "role_ref": {"kind": "ClusterRole", "name": "deployers"},
                                       "subjects": [{"kind": "Group", "name": "system:serviceaccounts:ci"}]}]
    assert "excludeClusterRoles: deploy*" in _to_node(bound)
    # an inclusion wins over the exclusions; another identity's exclusion changes nothing; a role of another name neither
    assert _to_node(_rbac(exclude_groups="system:serviceaccounts:ci", exclude_usernames="!system:serviceaccount:ci:deployer")) == ""
    assert _to_node(_rbac(exclude_usernames="system:serviceaccount:shop:*", exclude_roles="pod-creator, ci:pod-creator")) == ""
    # the fix says where the exemption is
    edge = next(e for e in build_graph(_rbac(exclude_groups="system:serviceaccounts:ci")).edges if e.dst == "node:cluster")
    assert "remove it from Kyverno's exclusions" in edge.fix
    # Pod Security Admission protects the namespace: Kyverno's exclusions do not open it
    psa = _rbac(exclude_groups="system:serviceaccounts:ci")
    psa["admission"] = {"shop": "Pod Security 'restricted' enforced"}
    assert _to_node(psa) == ""
    # Kyverno's configuration was not read: nothing is assumed about identities
    unread = _rbac()
    unread["kyverno_config"] = None
    assert _to_node(unread) == ""


def test_create_pods_everywhere_and_one_namespace_where_the_identity_is_not_checked():
    inv = _rbac(exclude_roles="ci:runner")
    inv["cluster_roles"] = [{"name": "pods-everywhere", "rules": [{"apiGroups": [""], "resources": ["pods"], "verbs": ["create"]}]}]
    inv["cluster_role_bindings"] = [{"namespace": "", "name": "b", "role_ref": {"kind": "ClusterRole", "name": "pods-everywhere"},
                                     "subjects": [{"kind": "ServiceAccount", "name": "deployer", "namespace": "ci"}]}]
    inv["admission"] = {"shop": "Kyverno: disallow-privileged", "ci": "Kyverno: disallow-privileged"}
    assert _to_node(inv) == ""                                 # every namespace protected, the identity checked
    inv["role_bindings"].append({"namespace": "ci", "name": "own", "role_ref": {"kind": "Role", "name": "runner"},
                                 "subjects": [{"kind": "ServiceAccount", "name": "deployer"}]})
    assert _to_node(inv) == ("create a privileged / hostPath pod in any namespace (admission evaluated; Kyverno does not "
                             "check this identity: excludeRoles: ci:runner)")


# ------------------------------------------------------------------ #308: what Gatekeeper leaves out, and its failure policy
GK_WEBHOOKS = json.loads((FIXTURES / "gatekeeper" / "validating-webhook.json").read_text())     # from its install manifest
GK_DENY = [{"kind": kind, "name": kind.lower(), "enforcement_action": "deny", "match": {"kinds": [{"apiGroups": [""], "kinds": ["Pod"]}]},
            "parameters": {}} for kind in ("K8sPSPPrivilegedContainer", "K8sPSPHostFilesystem", "K8sPSPHostNamespace")]


def _gatekeeper(namespaces: list[dict], match: list[dict] | None = None, **state) -> dict:
    from aisec.collectors.kubernetes.recon import gatekeeper_webhooks

    return {"namespaces": namespaces, "gatekeeper_webhook": True, "gatekeeper_constraints": GK_DENY,
            "gatekeeper_webhooks": gatekeeper_webhooks([GK_WEBHOOKS]), "gatekeeper_namespace": "gatekeeper-system",
            "gatekeeper_config": {"namespace": "gatekeeper-system", "match": match or []}, **state}


def test_gatekeeper_webhook_as_its_install_manifest_writes_it():
    from aisec.collectors.kubernetes.recon import gatekeeper_service_namespaces, gatekeeper_webhooks

    # only the webhook that evaluates constraints (the other one guards the ignore label on namespaces)
    (webhook,) = gatekeeper_webhooks([GK_WEBHOOKS])
    assert webhook["name"] == "validation.gatekeeper.sh" and webhook["pods"] and webhook["failure_policy"] == "Ignore"
    assert webhook["object_selector"] == {} and webhook["namespace_selector"] == {"matchExpressions": [
        {"key": "admission.gatekeeper.sh/ignore", "operator": "DoesNotExist"},
        {"key": "kubernetes.io/metadata.name", "operator": "NotIn", "values": ["gatekeeper-system"]}]}
    assert gatekeeper_service_namespaces([GK_WEBHOOKS]) == {"gatekeeper-system"}
    assert gatekeeper_webhooks([{"metadata": {"name": "kyverno-resource-validating-webhook-cfg"}, "webhooks": GK_WEBHOOKS["webhooks"]}]) == []
    # Gatekeeper's wildcards: a glob at the front, at the end, or both; nothing else
    for pattern, name, hit in (("kube-*", "kube-system", True), ("*-system", "kube-system", True), ("*system*", "system-kube", True),
                               ("kube-system", "kube-system", True), ("*", "anything", True), ("kube-*", "my-kube-ns", False),
                               ("*-system", "system-x", False), ("kube", "kube-system", False), ("k*e", "kube", False)):
        assert admission.gatekeeper_wildcard(pattern, name) is hit, (pattern, name)


def test_namespaces_gatekeeper_leaves_out_are_not_counted_as_protected():
    namespaces = [{"name": "shop", "labels": {}}, {"name": "kube-system", "labels": {}},
                  {"name": "legacy", "labels": {"admission.gatekeeper.sh/ignore": "migration in progress"}},
                  {"name": "gatekeeper-system", "labels": {"admission.gatekeeper.sh/ignore": "no-self-managing"}}]
    # as installed: the constraints apply everywhere, and Gatekeeper is not asked for its own namespace nor for one
    # that carries the ignore label. kube-system is checked (unlike Kyverno's default)
    blocked, notes = admission.evaluate(_gatekeeper(namespaces))
    assert set(blocked) == {"shop", "kube-system"} and blocked["shop"].startswith("Gatekeeper: ")
    assert notes == ["Gatekeeper does not check the pods of gatekeeper-system, legacy (its webhook is not called for the pods "
                     "of that namespace): not counted as protected, whatever its constraints say"]
    # its Config resource: only the entries of the webhook process (or every process) count
    match = [{"excluded_namespaces": ["kube-*", "payments"], "processes": ["*"]},
             {"excluded_namespaces": ["shop"], "processes": ["audit", "sync"]},
             {"excluded_namespaces": ["*-old"], "processes": ["audit", "webhook"]}]
    more = [*namespaces, {"name": "payments", "labels": {}}, {"name": "shop-old", "labels": {}}]
    blocked, notes = admission.evaluate(_gatekeeper(more, match))
    assert set(blocked) == {"shop"}
    assert notes == [          # one line per reason, in the order of the reasons
        "Gatekeeper does not check the pods of shop-old (its Config resource excludes *-old from the webhook): not "
        "counted as protected, whatever its constraints say",
        "Gatekeeper does not check the pods of kube-system (its Config resource excludes kube-* from the webhook): not "
        "counted as protected, whatever its constraints say",
        "Gatekeeper does not check the pods of payments (its Config resource excludes payments from the webhook): not "
        "counted as protected, whatever its constraints say",
        "Gatekeeper does not check the pods of gatekeeper-system, legacy (its webhook is not called for the pods of that "
        "namespace): not counted as protected, whatever its constraints say"]
    # Pod Security Admission still protects a namespace Gatekeeper leaves out
    psa = [{"name": "legacy", "labels": {"admission.gatekeeper.sh/ignore": "x", admission.PSA_LABEL: "baseline"}}]
    assert admission.evaluate(_gatekeeper(psa)) == ({"legacy": "Pod Security 'baseline' enforced"}, [])
    # the Config resource was not read: said, nothing assumed (Gatekeeper excludes nothing by default)
    blocked, notes = admission.evaluate(_gatekeeper(namespaces[:2], gatekeeper_config=None))
    assert set(blocked) == {"shop", "kube-system"} and notes == [
        "Gatekeeper's Config resource was not read (no right to get it): the namespaces it excludes from the webhook, "
        "if any, are not known"]
    # an inventory that does not say (written before): as before
    old = {"namespaces": namespaces, "gatekeeper_webhook": True, "gatekeeper_constraints": GK_DENY}
    assert set(admission.evaluate(old)[0]) == {"shop", "kube-system", "legacy", "gatekeeper-system"} and admission.evaluate(old)[1] == []


def test_a_gatekeeper_webhook_that_fails_open_is_a_finding():
    inv = _gatekeeper([{"name": "shop", "labels": {}}])
    assert admission.issues(inv) == [{"code": "gatekeeper-fails-open", "webhooks": ["validation.gatekeeper.sh"],
                                      "enforced": sorted(f"{c['kind']}/{c['name']}" for c in GK_DENY)}]
    (finding,) = k8s_admission.parse({"cloud": "kubernetes", "cluster": "lab.example.com:6443", "admission_issues": admission.issues(inv)})
    assert (finding.rule_id, finding.severity) == ("k8s-gatekeeper-fails-open", Severity.MEDIUM)
    assert finding.title == "Gatekeeper's webhook fails open: when it does not answer, what its 3 deny constraints reject is admitted"
    assert "failurePolicy: Ignore, the default of Gatekeeper's install" in finding.description and "failurePolicy: Fail" in finding.remediation
    assert RemediationAgent().propose(finding).policy_kind == "process"
    # the namespace stays counted as protected: the control is active
    assert "shop" in admission.evaluate(inv)[0]
    # failing closed, or nothing that rejects: no finding
    closed = _gatekeeper([{"name": "shop", "labels": {}}])
    closed["gatekeeper_webhooks"] = [{**closed["gatekeeper_webhooks"][0], "failure_policy": "Fail"}]
    assert admission.issues(closed) == []
    dry = _gatekeeper([{"name": "shop", "labels": {}}], gatekeeper_constraints=[{**GK_DENY[0], "enforcement_action": "dryrun"}])
    assert admission.issues(dry) == []


def test_the_collector_reads_gatekeepers_webhook_and_config():
    from aisec.collectors.kubernetes.recon import K8sRecon

    class Api(FakeApi):
        config = 200

        def get(self, url, params=None, timeout=None, verify=None, headers=None):
            if url.endswith("/apis/constraints.gatekeeper.sh/v1beta1"):
                return _Resp({"resources": [{"name": "k8spspprivilegedcontainer", "kind": "K8sPSPPrivilegedContainer"}]})
            if url.endswith("/k8spspprivilegedcontainer"):
                return _Resp({"items": [{"kind": "K8sPSPPrivilegedContainer", "metadata": {"name": "no-priv"}, "spec": {}}]})
            if url.endswith("validatingwebhookconfigurations"):
                return _Resp({"items": [GK_WEBHOOKS]})
            if "/configs/" in url:
                self.calls.append((url, headers))
                body = {"kind": "Config", "metadata": {"name": "config"}, "spec": {
                    "sync": {"syncOnly": [{"group": "", "version": "v1", "kind": "Namespace"}]},
                    "match": [{"excludedNamespaces": ["kube-*"], "processes": ["*"]}]}}
                return _Resp(body if self.config == 200 else {}, self.config)
            return super().get(url, params, timeout, verify, headers)

    api = Api()
    inv = K8sRecon(api="http://127.0.0.1:8001", session=api).collect()
    assert [u for u, _ in api.calls if "/configs/" in u] == [
        "http://127.0.0.1:8001/apis/config.gatekeeper.sh/v1alpha1/namespaces/gatekeeper-system/configs/config"]
    assert inv["gatekeeper_namespace"] == "gatekeeper-system" and [w["failure_policy"] for w in inv["gatekeeper_webhooks"]] == ["Ignore"]
    # of the Config resource, only what it excludes is kept
    assert inv["gatekeeper_config"] == {"namespace": "gatekeeper-system", "match": [{"excluded_namespaces": ["kube-*"], "processes": ["*"]}]}
    assert [i["code"] for i in inv["admission_issues"]] == ["gatekeeper-fails-open"]
    # the resource is optional: none means nothing is excluded. Not allowed to read it: not read
    for status, expected in ((404, {"namespace": "gatekeeper-system", "match": []}), (403, None)):
        api = Api()
        api.config = status
        assert K8sRecon(api="http://127.0.0.1:8001", session=api).collect()["gatekeeper_config"] == expected, status
    # a cluster without Gatekeeper: its Config is not asked for
    api = FakeApi()
    plain = K8sRecon(api="http://127.0.0.1:8001", session=api).collect()
    assert "gatekeeper_config" not in plain and not any("/configs/" in u for u, _ in api.calls)


# ------------------------------------------------------------------ #314: Kyverno policies that fail open
def test_kyverno_policies_that_reject_and_fail_open_are_a_finding():
    def ignoring(policies, name="disallow-privileged", **spec):
        return [{**p, "spec": {**p["spec"], **spec}} if p["metadata"]["name"] == name else p for p in policies]

    deny = _validating("Deny")
    closed = {"kyverno_webhook": True, "kyverno_version": "1.20.0", "kyverno_policies": deny, "kyverno_webhooks": [_webhook()]}
    assert admission.issues(closed) == []
    # one policy set to failurePolicy: Ignore. What a cluster where Kyverno 1.20.0 runs then shows: a second webhook,
    # -ignore, with failurePolicy Ignore; it does not say which policies it serves (both name them all in their path)
    ignore = {**_webhook(), "name": "vpol.validate.kyverno.svc-ignore", "failure_policy": "Ignore"}
    inv = {**closed, "kyverno_policies": ignoring(deny, failurePolicy="Ignore"), "kyverno_webhooks": [_webhook(), ignore]}
    assert admission.issues(inv) == [{"code": "kyverno-fails-open", "webhooks": ["vpol.validate.kyverno.svc-ignore"],
                                      "enforced": ["disallow-privileged"]}]
    (finding,) = k8s_admission.parse({"cloud": "kubernetes", "admission_issues": admission.issues(inv)})
    assert (finding.rule_id, finding.severity) == ("k8s-kyverno-fails-open", Severity.MEDIUM)
    assert finding.title == "1 Kyverno policy that rejects fails open: when Kyverno does not answer, what it rejects is admitted"
    assert finding.description.startswith("disallow-privileged: set to failurePolicy: Ignore.")
    assert "(webhook vpol.validate.kyverno.svc-ignore, failurePolicy: Ignore)" in finding.description
    assert RemediationAgent().propose(finding).policy_kind == "process"
    # a policy that only reports: nothing is lost when it is skipped. The -ignore webhook alone says nothing
    audit = ignoring(deny, failurePolicy="Ignore", validationActions=["Audit"])
    assert admission.issues({**inv, "kyverno_policies": audit}) == []
    assert admission.issues({**inv, "kyverno_policies": deny}) == []
    # the policy says Ignore and the cluster shows no webhook that fails open: not said
    assert admission.issues({**inv, "kyverno_webhooks": [_webhook()]}) == []
    assert admission.issues({**inv, "kyverno_webhooks": [{**ignore, "pods": False}]}) == []
    # an inventory without the webhooks (written before): from the policies alone
    old = {k: v for k, v in inv.items() if k != "kyverno_webhooks"}
    assert admission.issues(old) == [{"code": "kyverno-fails-open", "webhooks": [], "enforced": ["disallow-privileged"]}]
    # kyverno.io policies (Kyverno 1.19 and older): spec.webhookConfiguration.failurePolicy, or the deprecated spec.failurePolicy
    for spec in ({"webhookConfiguration": {"failurePolicy": "Ignore"}}, {"failurePolicy": "Ignore"}):
        legacy = _policy("Enforce")
        legacy["spec"].update(spec)
        got = admission.issues({"kyverno_webhook": True, "kyverno_version": "1.19.4", "kyverno_policies": [legacy],
                                "kyverno_webhooks": [{**ignore, "name": "validate.kyverno.svc-ignore"}]})
        assert got == [{"code": "kyverno-fails-open", "webhooks": ["validate.kyverno.svc-ignore"], "enforced": ["high-priority-security"]}]
    assert not admission.fails_open(_policy("Enforce")) and not admission.fails_open(deny[0])


# ------------------------------------------------------------------ #315: Kubernetes' own admission policies, listed and not evaluated
PODS = [{"apiGroups": [""], "apiVersions": ["v1"], "operations": ["CREATE", "UPDATE"], "resources": ["pods"]}]


def _vap(name: str, rules=None, **spec) -> dict:
    return {"metadata": {"name": name}, "spec": {"matchConstraints": {"resourceRules": PODS if rules is None else rules},
                                                 "validations": [{"expression": "object.spec.hostNetwork != true"}], **spec}}


def _binding(name: str, policy: str, actions=("Deny",), **spec) -> dict:
    return {"metadata": {"name": name}, "spec": {"policyName": policy, "validationActions": list(actions), **spec}}


def test_native_admission_policies_that_deny_pods_are_listed_and_not_counted():
    from aisec.collectors.kubernetes.recon import native_bindings

    prod = {"matchLabels": {"env": "prod"}}
    policies = [_vap("no-host-network"), _vap("only-deployments", rules=[{**PODS[0], "apiGroups": ["apps"], "resources": ["deployments"]}]),
                _vap("skippable", failurePolicy="Ignore", matchConstraints={"resourceRules": PODS, "namespaceSelector": prod})]
    bindings = [_binding("everywhere", "no-host-network"),
                _binding("prod-only", "skippable", matchResources={"namespaceSelector": {"matchLabels": {"team": "shop"}}}),
                _binding("warns", "no-host-network", actions=("Warn", "Audit")),          # does not deny
                _binding("orphan", "deleted-policy"),                                    # "invalid and will be ignored"
                _binding("deployments", "only-deployments"),                             # pods are not sent to it
                _binding("narrowed", "no-host-network", matchResources={"resourceRules": [{**PODS[0], "resources": ["services"]}]})]
    kept = native_bindings(policies, bindings)
    assert kept == [
        {"name": "everywhere", "policy": "no-host-network", "namespace_selectors": [], "object_selectors": False, "failure_policy": "Fail"},
        {"name": "prod-only", "policy": "skippable", "namespace_selectors": [prod, {"matchLabels": {"team": "shop"}}],
         "object_selectors": False, "failure_policy": "Ignore"}]
    namespaces = [{"name": "shop", "labels": {"env": "prod", "team": "shop"}}, {"name": "ci", "labels": {"env": "prod"}},
                  {"name": "jobs", "labels": {admission.PSA_LABEL: "baseline"}}]
    blocked, notes = admission.evaluate({"namespaces": namespaces, "admission_policy_bindings": kept})
    # nothing is counted as protected on their account; where nothing else protects, the move is an upper bound
    assert blocked == {"jobs": "Pod Security 'baseline' enforced"}
    assert notes == [
        "ValidatingAdmissionPolicy no-host-network (binding everywhere) denies and applies to the pods of ci, shop. Its "
        "rules are CEL expressions, not evaluated here: create pods -> node is kept there as an upper bound",
        "ValidatingAdmissionPolicy skippable (binding prod-only) denies and applies to the pods of shop. Its rules are CEL "
        "expressions, not evaluated here: create pods -> node is kept there as an upper bound"]
    # every namespace it applies to is already protected: nothing to say
    assert admission.evaluate({"namespaces": namespaces[2:], "admission_policy_bindings": kept}) == ({"jobs": "Pod Security 'baseline' enforced"}, [])
    assert native_bindings([], bindings) == [] and native_bindings(policies, []) == []


def test_the_collector_lists_native_admission_policies():
    from aisec.collectors.kubernetes.recon import K8sRecon

    class Api(FakeApi):
        def get(self, url, params=None, timeout=None, verify=None, headers=None):
            if url.endswith("/validatingadmissionpolicies"):
                return _Resp({"items": [_vap("no-host-network")]})
            if url.endswith("/validatingadmissionpolicybindings"):
                return _Resp({"items": [_binding("everywhere", "no-host-network")]})
            if url.endswith("/api/v1/namespaces"):
                return _Resp({"items": [{"metadata": {"name": "shop", "labels": {}}}]})
            return super().get(url, params, timeout, verify, headers)

    inv = K8sRecon(api="http://127.0.0.1:8001", session=Api()).collect()
    assert [(b["name"], b["policy"]) for b in inv["admission_policy_bindings"]] == [("everywhere", "no-host-network")]
    assert inv["admission"] == {} and any("ValidatingAdmissionPolicy no-host-network (binding everywhere)" in n for n in inv["admission_notes"])
    # an API server without them, or with none that denies pods: no key, no note
    plain = K8sRecon(api="http://127.0.0.1:8001", session=FakeApi()).collect()
    assert "admission_policy_bindings" not in plain and plain["admission_notes"] == []
