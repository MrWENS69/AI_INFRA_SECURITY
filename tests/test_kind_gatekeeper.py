"""Gatekeeper's library constraints on a cluster where Gatekeeper runs: kind, in CI (#308, kubernetes-deploy.yml).

``aisec recon k8s`` decides from the cluster's objects which namespaces Gatekeeper protects. Here Gatekeeper answers:
the three escape shapes are created for real, in a namespace it checks and in one its Config resource excludes from
the webhook, and what the collector says must be what the cluster does.
"""
import copy
import json
import os
import subprocess
import time

import pytest
import yaml

from aisec.collectors.kubernetes import policies as k8s
from aisec.collectors.kubernetes.recon import K8sRecon
from aisec.ingest import k8s_admission

KUBECONFIG = os.getenv("AISEC_GATEKEEPER_KUBECONFIG")
EXCLUDED = "aisec-excluded"
CONSTRAINTS = {"K8sPSPPrivilegedContainer": "aisec-no-privileged", "K8sPSPHostFilesystem": "aisec-no-host-path",
               "K8sPSPHostNamespace": "aisec-no-host-namespace"}
pytestmark = pytest.mark.skipif(not KUBECONFIG, reason="set AISEC_GATEKEEPER_KUBECONFIG (kind with Gatekeeper and its library templates)")


def kubectl(*args: str, stdin: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(["kubectl", "--kubeconfig", KUBECONFIG, *args], input=stdin, capture_output=True, text=True,
                          timeout=180)


def create(resource: dict) -> subprocess.CompletedProcess:
    proc = kubectl("create", "-f", "-", stdin=yaml.safe_dump(resource))
    if proc.returncode == 0:
        meta = resource["metadata"]
        kubectl("delete", "pod", meta["name"], "-n", meta["namespace"], "--ignore-not-found", "--wait=false")
    return proc


def by_gatekeeper(proc: subprocess.CompletedProcess) -> bool:
    return proc.returncode != 0 and "admission webhook" in proc.stderr and "validation.gatekeeper.sh" in proc.stderr


def shape(name: str, namespace: str) -> dict:
    """One of the three escape shapes, as the API server itself accepts it."""
    pod = copy.deepcopy(k8s.SAFE_POD)
    pod["metadata"] = {"name": f"aisec-{name}", "namespace": namespace}
    if name == "privileged":
        pod["spec"]["containers"][0]["securityContext"] = {"privileged": True}
    else:
        k8s.MUTATIONS[name][0](pod)
    return pod


def wait(what: str, check, seconds: int = 240):
    deadline = time.monotonic() + seconds
    while True:
        got = check()
        if got:
            return got
        assert time.monotonic() < deadline, f"timed out waiting for {what}"
        time.sleep(3)


@pytest.fixture(scope="module")
def enforced():
    """Deny constraints of the three library templates aisec recognizes, once Gatekeeper refuses a privileged pod."""
    docs = [{"apiVersion": "constraints.gatekeeper.sh/v1beta1", "kind": kind, "metadata": {"name": name},
             "spec": {"enforcementAction": "deny", "match": {"kinds": [{"apiGroups": [""], "kinds": ["Pod"]}]}}}
            for kind, name in CONSTRAINTS.items()]
    applied = wait("the constraint kinds to be served",
                   lambda: (p := kubectl("apply", "-f", "-", stdin=yaml.safe_dump_all(docs))).returncode == 0 and p, seconds=180)
    assert applied.returncode == 0, applied.stderr
    return wait("Gatekeeper to refuse a privileged pod", lambda: (p := create(shape("privileged", "default"))) and by_gatekeeper(p) and p)


def test_the_three_escape_shapes_are_refused_with_the_constraint_named(enforced):
    for name, constraint in (("privileged", "aisec-no-privileged"), ("host-path", "aisec-no-host-path"), ("host-pid", "aisec-no-host-namespace")):
        proc = wait(f"Gatekeeper to refuse the {name} pod", lambda n=name: (p := create(shape(n, "default"))) and by_gatekeeper(p) and p, seconds=120)
        assert constraint in proc.stderr, proc.stderr
    # the compliant pod comes in
    safe = copy.deepcopy(k8s.SAFE_POD)
    assert create(safe).returncode == 0
    # kube-system is checked too: Gatekeeper exempts nothing but its own namespace by default
    assert by_gatekeeper(create(shape("privileged", "kube-system")))


def test_the_ignore_label_cannot_be_put_on_a_namespace_gatekeeper_was_not_told_about(enforced):
    # Gatekeeper's own webhook on namespaces answers within 3 seconds or the request fails ("context deadline
    # exceeded", seen once right after the rollout): the creation waits for it, as the other steps do
    wait("the namespace to be created", lambda: (p := kubectl("create", "namespace", EXCLUDED)).returncode == 0
         or "AlreadyExists" in p.stderr, seconds=120)
    assert kubectl("get", "namespace", EXCLUDED).returncode == 0
    proc = kubectl("label", "namespace", EXCLUDED, "admission.gatekeeper.sh/ignore=test")
    print(f"\nlabelling a namespace that is not exempt: exit {proc.returncode}: {(proc.stderr or proc.stdout).strip()[-300:]}")
    assert proc.returncode != 0 and "gatekeeper" in proc.stderr


def test_a_namespace_the_config_resource_excludes_admits_what_the_constraints_reject(enforced):
    assert by_gatekeeper(create(shape("privileged", EXCLUDED)))        # checked, as any namespace
    config = {"apiVersion": "config.gatekeeper.sh/v1alpha1", "kind": "Config", "metadata": {"name": "config", "namespace": "gatekeeper-system"},
              "spec": {"match": [{"excludedNamespaces": [EXCLUDED], "processes": ["webhook"]}]}}
    applied = kubectl("apply", "-f", "-", stdin=yaml.safe_dump(config))
    assert applied.returncode == 0, applied.stderr
    wait("Gatekeeper to stop checking the excluded namespace", lambda: create(shape("privileged", EXCLUDED)).returncode == 0, seconds=180)
    assert by_gatekeeper(create(shape("privileged", "default")))       # and only that one


def test_recon_counts_as_protected_what_the_cluster_protects(enforced):
    inv = K8sRecon(kubeconfig=KUBECONFIG).collect()
    assert inv["gatekeeper_webhook"] and inv["gatekeeper_namespace"] == "gatekeeper-system"
    assert [(w["name"], w["failure_policy"], w["pods"]) for w in inv["gatekeeper_webhooks"]] == [("validation.gatekeeper.sh", "Ignore", True)]
    assert inv["gatekeeper_config"] == {"namespace": "gatekeeper-system", "match": [{"excluded_namespaces": [EXCLUDED], "processes": ["webhook"]}]}
    protected = {ns for ns, why in inv["admission"].items() if why.startswith("Gatekeeper: ")}
    assert {"default", "kube-system"} <= protected and EXCLUDED not in inv["admission"]
    assert all(name in inv["admission"]["default"] for name in CONSTRAINTS.values())
    # Gatekeeper's own namespace: its webhook is not called there, Pod Security Admission protects it (its manifest)
    assert inv["admission"]["gatekeeper-system"].startswith("Pod Security")
    assert any(f"Gatekeeper does not check the pods of {EXCLUDED} (its Config resource excludes {EXCLUDED} from the webhook)" in n
               for n in inv["admission_notes"]), inv["admission_notes"]
    # the webhook fails open, as installed: a finding
    assert [i["code"] for i in inv["admission_issues"]] == ["gatekeeper-fails-open"]
    assert [f.rule_id for f in k8s_admission.parse(inv)] == ["k8s-gatekeeper-fails-open"]
    print("\nadmission:", json.dumps(inv["admission"], indent=1))


def test_what_recon_says_of_each_namespace_is_what_a_dry_run_answers(enforced):
    """#312: the inference against the observation, namespace by namespace (an escape pod in a server-side dry run,
    made as a service account that may create pods everywhere)."""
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
    assert answers[EXCLUDED][0] and not answers["default"][0] and not answers["kube-system"][0]
    assert "PodSecurity" in answers["gatekeeper-system"][1]      # its own namespace: Pod Security, not Gatekeeper
