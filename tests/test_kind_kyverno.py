"""The Kyverno policies on a cluster where Kyverno runs: kind, in CI (#302, kubernetes-deploy.yml).

Everywhere else the policies are evaluated offline, by the Kyverno CLI. Here Kyverno's admission controller answers:
every risky shape of the fuzzer is created for real and must be refused by its control, the compliant pod must come
in, a pod in a namespace Kyverno leaves out must come in whatever the policies say (#303), and what
``aisec recon k8s`` says of the cluster must be what the cluster does.
"""
import copy
import json
import os
import subprocess
import time

import pytest
import yaml
from conftest import FIXTURES

from aisec.collectors.kubernetes import policies as k8s
from aisec.collectors.kubernetes.recon import K8sRecon
from aisec.ingest import k8s_admission

ROOT = FIXTURES.parents[1]
POLICY = ROOT / "policies" / "kubernetes" / "high-priority-kyverno.yml"
LEGACY = ROOT / "policies" / "kubernetes" / "legacy" / "high-priority-kyverno-clusterpolicy.yml"
KUBECONFIG = os.getenv("AISEC_KYVERNO_KUBECONFIG")
VERSION = os.getenv("AISEC_KYVERNO_VERSION", "")       # the Kyverno the job installed
WEBHOOKS = "kyverno-resource-validating-webhook-cfg"
pytestmark = pytest.mark.skipif(not KUBECONFIG, reason="set AISEC_KYVERNO_KUBECONFIG (kind with Kyverno installed)")


def kubectl(*args: str, stdin: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(["kubectl", "--kubeconfig", KUBECONFIG, *args], input=stdin, capture_output=True, text=True,
                          timeout=180)


def create(resource: dict) -> subprocess.CompletedProcess:
    return kubectl("create", "-f", "-", stdin=yaml.safe_dump(resource))


def delete(resource: dict) -> None:
    meta = resource["metadata"]
    kubectl("delete", resource["kind"].lower(), meta["name"], "-n", meta.get("namespace", "default"),
            "--ignore-not-found", "--wait=false")


def by_kyverno(proc: subprocess.CompletedProcess) -> bool:
    """Was the creation refused by Kyverno's webhook (and not by the API server's own validation)?"""
    return proc.returncode != 0 and "admission webhook" in proc.stderr and "kyverno" in proc.stderr


def privileged(namespace: str, name: str = "aisec-privileged") -> dict:
    """A privileged pod the API server itself accepts (the fuzzer's shape also keeps allowPrivilegeEscalation: false,
    a combination the API server refuses before any admission policy is asked)."""
    pod = copy.deepcopy(k8s.SAFE_POD)
    pod["metadata"] = {"name": name, "namespace": namespace}
    pod["spec"]["containers"][0]["securityContext"] = {"privileged": True}
    return pod


def policies(action: str) -> str:
    docs = list(yaml.safe_load_all(POLICY.read_text()))
    for doc in docs:
        doc["spec"]["validationActions"] = [action]
    return yaml.safe_dump_all(docs)


def wait(what: str, check, seconds: int = 240):
    deadline = time.monotonic() + seconds
    while True:
        got = check()
        if got:
            return got
        assert time.monotonic() < deadline, f"timed out waiting for {what}"
        time.sleep(3)


@pytest.fixture(scope="module")
def audit():
    """The policies as the repository ships them (Audit), accepted by the cluster and known to Kyverno's webhook."""
    applied = kubectl("apply", "-f", str(POLICY))
    assert applied.returncode == 0, applied.stderr

    def configured():
        conf = kubectl("get", "validatingwebhookconfiguration", WEBHOOKS, "-o", "json")
        names = [w["name"] for w in json.loads(conf.stdout).get("webhooks") or []] if conf.returncode == 0 else []
        return [n for n in names if n.startswith("vpol.validate.kyverno.svc")]
    return wait("Kyverno's webhook to know the ValidatingPolicies", configured)


@pytest.fixture(scope="module")
def deny(audit):
    """The same policies with validationActions: [Deny], once Kyverno refuses a privileged pod in `default`."""
    applied = kubectl("apply", "-f", "-", stdin=policies("Deny"))
    assert applied.returncode == 0, applied.stderr
    probe = privileged("default", "aisec-probe")

    def refused():
        proc = create(probe)
        if proc.returncode == 0:
            delete(probe)
            time.sleep(2)
        return proc if by_kyverno(proc) else None
    return wait("Kyverno to refuse a privileged pod", refused)


def test_the_cluster_accepts_the_policies_and_calls_kyverno_for_them(audit):
    got = json.loads(kubectl("get", "validatingpolicies.policies.kyverno.io", "-o", "json").stdout)["items"]
    assert sorted(p["metadata"]["name"] for p in got) == sorted(d["metadata"]["name"] for d in yaml.safe_load_all(POLICY.read_text()))
    assert all(p["apiVersion"] == "policies.kyverno.io/v1" for p in got)
    # the webhooks of ValidatingPolicy are in the configuration object aisec looks for (#301)
    print("\nwebhooks of ValidatingPolicy in", WEBHOOKS, ":", audit)


def test_in_audit_recon_reads_the_policies_and_says_they_only_report(audit):
    inv = K8sRecon(kubeconfig=KUBECONFIG).collect()
    assert inv["kyverno_version"] == VERSION and inv["kyverno_webhook"] and inv["kyverno_namespace"] == "kyverno"
    assert sorted((p["kind"], p["metadata"]["name"]) for p in inv["kyverno_policies"]) == sorted(
        ("ValidatingPolicy", d["metadata"]["name"]) for d in yaml.safe_load_all(POLICY.read_text()))
    assert not any(why.startswith("Kyverno") for why in inv["admission"].values())
    assert [i["code"] for i in inv["admission_issues"]] == ["kyverno-audit-only"]
    assert [f.rule_id for f in k8s_admission.parse(inv)] == ["k8s-kyverno-audit-only"]
    # Kyverno's own configuration was read, and it is the default one of its install manifest
    default = json.loads((FIXTURES / "kyverno" / "default-config.json").read_text())
    assert inv["kyverno_config"]["resource_filters"] == default["resourceFilters"]
    assert inv["kyverno_config"]["exclude_groups"] == default["excludeGroups"]
    # the webhooks that evaluate policies: sent the pods, not called for kube-system nor for Kyverno's namespace
    assert inv["kyverno_webhooks"] and all(w["name"].startswith("vpol.validate.kyverno.svc") and w["pods"] and not w["object_selector"]
                                           for w in inv["kyverno_webhooks"])
    excluded = json.loads(default["webhooks"])["namespaceSelector"]["matchExpressions"]      # NotIn kube-system, NotIn kyverno
    assert all(w["namespace_selector"].get("matchExpressions") == excluded and not w["namespace_selector"].get("matchLabels")
               for w in inv["kyverno_webhooks"]), inv["kyverno_webhooks"]


def test_every_risky_shape_is_refused_and_kyverno_names_the_control(deny):
    assert "disallow-privileged" in deny.stderr, deny.stderr
    admitted, wrong, kyverno, api = [], [], [], []
    for name, control, resource in k8s.variants():
        if name.endswith("-ephemeral"):
            continue        # the API server refuses ephemeral containers at creation, whatever the policies
        proc = create(resource)
        if proc.returncode == 0:
            admitted.append(name)
            delete(resource)
        elif by_kyverno(proc):
            kyverno.append(name)
            if control not in proc.stderr:
                wrong.append((name, control, proc.stderr.strip()[-300:]))
        else:
            api.append((name, proc.stderr.strip()[-160:]))
    print(f"\nrefused by Kyverno: {len(kyverno)}; refused by the API server's own validation: {len(api)}")
    for name, why in api:
        print(f"  API server: {name}: {why}")
    assert admitted == [], f"admitted by a cluster whose policies reject: {admitted}"
    assert wrong == [], wrong
    # the API server refuses some shapes itself (privileged with allowPrivilegeEscalation: false); the others are Kyverno's
    assert len(kyverno) >= 20 and {n for n in kyverno if n.startswith("fzd-")}, (kyverno, api)


def test_the_compliant_pod_comes_in(deny):
    proc = create(k8s.SAFE_POD)
    delete(k8s.SAFE_POD)
    assert proc.returncode == 0, proc.stderr


def test_a_namespace_kyverno_leaves_out_admits_what_the_policies_reject(deny):
    # the same pod: refused in `default`, admitted in kube-system (Kyverno's webhook is not called there, #303)
    refused = create(privileged("default"))
    assert by_kyverno(refused) and "disallow-privileged" in refused.stderr, refused.stderr
    for namespace in ("kube-system", "kube-public", "kube-node-lease"):
        pod = privileged(namespace)
        proc = create(pod)
        delete(pod)
        assert proc.returncode == 0, f"{namespace}: {proc.stderr}"


def test_recon_counts_as_protected_what_the_cluster_protects(deny):
    inv = K8sRecon(kubeconfig=KUBECONFIG).collect()
    protected = {ns for ns, why in inv["admission"].items() if why.startswith("Kyverno: ")}
    assert "default" in protected and "disallow-privileged" in inv["admission"]["default"]
    assert not protected & {"kube-system", "kube-public", "kube-node-lease", "kyverno"}
    notes = " | ".join(inv["admission_notes"])
    assert "Kyverno does not check the pods of kube-system, kyverno" in notes and "resource filter [*/*,kube-public,*]" in notes
    assert inv["admission_issues"] == [] and k8s_admission.parse(inv) == []


def test_what_this_kyverno_answers_to_a_kyverno_io_cluster_policy(deny):
    # recorded, not assumed: Kyverno's source says the creation of a kyverno.io policy is refused from 1.20
    proc = kubectl("create", "-f", str(LEGACY))
    print(f"\nkubectl create of a kyverno.io ClusterPolicy on Kyverno {VERSION}: exit {proc.returncode}: "
          f"{(proc.stderr or proc.stdout).strip()[-400:]}")
    if proc.returncode == 0:
        kubectl("delete", "-f", str(LEGACY), "--ignore-not-found", "--wait=false")
    assert proc.returncode != 0, "a kyverno.io ClusterPolicy was accepted: see what recon and #299's note say of it"


def test_an_identity_kyverno_is_told_not_to_check_creates_what_the_policies_reject(deny):
    """#304: before any policy, Kyverno lets through the requests of the identities its ConfigMap excludes. The
    graph must keep the move to the node for a service account among them, and only for it."""
    from aisec.paths import build_graph

    probe, pod = "system:serviceaccount:default:probe", privileged("default", "aisec-as-probe")

    def as_probe() -> subprocess.CompletedProcess:
        proc = kubectl("create", "-f", "-", "--as", probe, stdin=yaml.safe_dump(pod))
        if proc.returncode == 0:
            delete(pod)
        return proc

    def to_node() -> str:
        graph = build_graph(K8sRecon(kubeconfig=KUBECONFIG).collect())
        return next((e.technique for e in graph.edges if (e.src, e.dst) == ("sa:default/probe", "node:cluster")), "")

    for args in (("create", "serviceaccount", "probe", "-n", "default"),
                 ("create", "role", "pod-creator", "--verb=create", "--resource=pods", "-n", "default"),
                 ("create", "rolebinding", "probe-creates-pods", "--role=pod-creator", "--serviceaccount=default:probe", "-n", "default")):
        made = kubectl(*args)
        assert made.returncode == 0, made.stderr
    # Kyverno checks it: refused, and the namespace is protected from it
    refused = as_probe()
    assert by_kyverno(refused) and "disallow-privileged" in refused.stderr, refused.stderr
    assert to_node() == ""
    try:
        patched = kubectl("-n", "kyverno", "patch", "configmap", "kyverno", "--type", "merge", "-p",
                          json.dumps({"data": {"excludeRoles": "default:pod-creator"}}))
        assert patched.returncode == 0, patched.stderr
        # Kyverno reloads its ConfigMap by itself
        wait("Kyverno to stop checking the excluded identity", lambda: as_probe().returncode == 0, seconds=180)
        # only that identity: the same pod from the admin of the cluster is still refused
        other = create(privileged("default", "aisec-as-admin"))
        assert by_kyverno(other) and "disallow-privileged" in other.stderr, other.stderr
        assert to_node() == ("create a privileged / hostPath pod in default (admission evaluated; Kyverno does not check "
                             "this identity: excludeRoles: default:pod-creator)")
    finally:
        kubectl("-n", "kyverno", "patch", "configmap", "kyverno", "--type", "merge", "-p", json.dumps({"data": {"excludeRoles": ""}}))


def test_what_recon_says_of_each_namespace_is_what_a_dry_run_answers(deny):
    """#312: the inference (the cluster's objects, read by the collector) against the observation (an escape pod in
    a server-side dry run, made as a service account that may create pods everywhere). Then a case that only the
    group of the service account's namespace explains."""
    from aisec.paths import build_graph
    from aisec.redteam.validate import K8sLab

    for args in (("create", "serviceaccount", "aisec-prober", "-n", "default"),
                 ("create", "clusterrole", "aisec-pod-creator", "--verb=create", "--resource=pods"),
                 ("create", "clusterrolebinding", "aisec-prober-creates-pods", "--clusterrole=aisec-pod-creator",
                  "--serviceaccount=default:aisec-prober")):
        made = kubectl(*args)
        assert made.returncode == 0, made.stderr
    lab = K8sLab(kubeconfig=KUBECONFIG)
    inv = lab.inventory()
    answers = {n["name"]: lab.dry_run_escape_pod("default/aisec-prober", n["name"]) for n in inv["namespaces"]}
    print("\ndry run of an escape pod, namespace by namespace:")
    for ns, (admitted, why) in sorted(answers.items()):
        print(f"  {ns}: {'admitted' if admitted else 'refused'} | recon: {inv['admission'].get(ns, 'not protected')} | {why[:110]}")
    assert {ns for ns, (admitted, _) in answers.items() if not admitted} == set(inv["admission"])
    assert not answers["default"][0] and answers["kube-system"][0] and answers["kyverno"][0]

    def to_node() -> str:
        graph = build_graph(K8sRecon(kubeconfig=KUBECONFIG).collect())
        return next((e.technique for e in graph.edges if (e.src, e.dst) == ("sa:default/aisec-prober", "node:cluster")), "")

    # the prober reaches the node through the namespaces Kyverno leaves out, not through `default`
    assert "any namespace" in to_node() and "does not check this identity" not in to_node()
    try:
        patched = kubectl("-n", "kyverno", "patch", "configmap", "kyverno", "--type", "merge", "-p",
                          json.dumps({"data": {"excludeGroups": "system:nodes,system:serviceaccounts:default"}}))
        assert patched.returncode == 0, patched.stderr
        # only a request that carries the group of the service account's namespace is let through
        wait("Kyverno to stop checking the service accounts of `default`",
             lambda: lab.dry_run_escape_pod("default/aisec-prober", "default")[0], seconds=180)
        assert "Kyverno does not check this identity: excludeGroups: system:serviceaccounts:default" in to_node()
    finally:
        kubectl("-n", "kyverno", "patch", "configmap", "kyverno", "--type", "merge", "-p", json.dumps({"data": {"excludeGroups": "system:nodes"}}))


def test_a_policy_that_rejects_and_fails_open_is_reported(deny):
    """#314: what the cluster's webhook configuration shows for a policy with failurePolicy: Ignore, and what
    aisec recon k8s says of it."""
    policy = next(d for d in yaml.safe_load_all(policies("Deny")) if d["metadata"]["name"] == "disallow-latest-tag")
    policy["metadata"] = {"name": "aisec-fail-open"}
    policy["spec"]["failurePolicy"] = "Ignore"
    applied = kubectl("apply", "-f", "-", stdin=yaml.safe_dump(policy))
    assert applied.returncode == 0, applied.stderr

    def entries() -> list[tuple[str, str, str]]:
        conf = json.loads(kubectl("get", "validatingwebhookconfiguration", WEBHOOKS, "-o", "json").stdout)
        return [(w["name"], w.get("failurePolicy", ""), (w["clientConfig"].get("service") or {}).get("path", ""))
                for w in conf.get("webhooks") or []]
    try:
        seen = wait("Kyverno's webhook to show the policy that fails open",
                    lambda: (e := entries()) and any("aisec-fail-open" in path for _, _, path in e) and e, seconds=180)
        print("\nwebhooks of", WEBHOOKS, "with a policy that fails open:")
        for name, failure, path in seen:
            print(f"  {name} | failurePolicy {failure} | {path}")
        inv = K8sRecon(kubeconfig=KUBECONFIG).collect()
        opened = [i for i in inv["admission_issues"] if i["code"] == "kyverno-fails-open"]
        # both webhooks name every policy in their path: which one fails open is read on the policy itself
        assert all("aisec-fail-open" in path and "disallow-privileged" in path for name, _, path in seen if name.startswith("vpol.")), seen
        assert opened == [{"code": "kyverno-fails-open", "webhooks": ["vpol.validate.kyverno.svc-ignore"], "enforced": ["aisec-fail-open"]}], (
            opened, inv["kyverno_webhooks"])
        assert [f.rule_id for f in k8s_admission.parse(inv)] == ["k8s-kyverno-fails-open"]
        assert "default" in inv["admission"]       # the namespaces stay counted as protected
    finally:
        kubectl("delete", "validatingpolicies.policies.kyverno.io", "aisec-fail-open", "--ignore-not-found", "--wait=false")


def test_a_native_admission_policy_is_named_and_not_counted(deny):
    """#315: Kubernetes' own ValidatingAdmissionPolicy. aisec does not evaluate its CEL rules: it must say where
    such a policy applies, and count nothing as protected on its account. Here it protects kube-public, a namespace
    Kyverno leaves out."""
    from aisec.redteam.validate import K8sLab

    objects = [
        {"apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicy", "metadata": {"name": "aisec-native"},
         "spec": {"failurePolicy": "Fail",
                  "matchConstraints": {"resourceRules": [{"apiGroups": [""], "apiVersions": ["v1"], "operations": ["CREATE", "UPDATE"],
                                                          "resources": ["pods"]}]},
                  "validations": [{"expression": "object.spec.containers.all(c, !has(c.securityContext) || "
                                                 "!has(c.securityContext.privileged) || c.securityContext.privileged == false)",
                                   "message": "privileged containers are not allowed (aisec-native)"}]}},
        {"apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicyBinding", "metadata": {"name": "aisec-native-kube-public"},
         "spec": {"policyName": "aisec-native", "validationActions": ["Deny"],
                  "matchResources": {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-public"}}}}}]
    lab = K8sLab(kubeconfig=KUBECONFIG)
    kubectl("create", "serviceaccount", "aisec-native-prober", "-n", "default")
    kubectl("create", "clusterrole", "aisec-native-pod-creator", "--verb=create", "--resource=pods")
    kubectl("create", "clusterrolebinding", "aisec-native-prober-creates-pods", "--clusterrole=aisec-native-pod-creator",
            "--serviceaccount=default:aisec-native-prober")
    assert lab.dry_run_escape_pod("default/aisec-native-prober", "kube-public")[0]        # admitted: Kyverno leaves it out
    applied = kubectl("apply", "-f", "-", stdin=yaml.safe_dump_all(objects))
    assert applied.returncode == 0, applied.stderr
    try:
        refused = wait("the API server to enforce the native policy",
                       lambda: (r := lab.dry_run_escape_pod("default/aisec-native-prober", "kube-public")) and not r[0] and r, seconds=120)
        print("\nrefused by the native policy:", refused[1][:200])
        assert "aisec-native" in refused[1]
        inv = K8sRecon(kubeconfig=KUBECONFIG).collect()
        assert [(b["name"], b["policy"]) for b in inv["admission_policy_bindings"]] == [("aisec-native-kube-public", "aisec-native")]
        assert "kube-public" not in inv["admission"]             # not evaluated: not counted as protected
        assert any(n.startswith("ValidatingAdmissionPolicy aisec-native (binding aisec-native-kube-public) denies and applies to "
                                "the pods of kube-public.") for n in inv["admission_notes"]), inv["admission_notes"]
    finally:
        kubectl("delete", "validatingadmissionpolicybinding", "aisec-native-kube-public", "--ignore-not-found", "--wait=false")
        kubectl("delete", "validatingadmissionpolicy", "aisec-native", "--ignore-not-found", "--wait=false")
