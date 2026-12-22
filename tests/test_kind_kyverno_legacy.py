"""The legacy ClusterPolicy on a cluster where Kyverno 1.19 runs: kind, in CI (#321, kubernetes-deploy.yml).

What aisec does for a cluster on Kyverno 1.19 or older (the kyverno.io ClusterPolicy path) was written from the
Kyverno CLI and from what Kyverno 1.20 does. Here a Kyverno 1.19 answers: the ClusterPolicy is accepted, every
risky shape of the fuzzer is created for real and must be refused by its rule, and what ``aisec recon k8s`` says
of the cluster, with the CLI of that release, must be what the cluster does.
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
LEGACY = ROOT / "policies" / "kubernetes" / "legacy" / "high-priority-kyverno-clusterpolicy.yml"
POLICY = ROOT / "policies" / "kubernetes" / "high-priority-kyverno.yml"
KUBECONFIG = os.getenv("AISEC_KYVERNO_LEGACY_KUBECONFIG")
VERSION = os.getenv("AISEC_KYVERNO_LEGACY_VERSION", "")       # the Kyverno the job installed, and its CLI
WEBHOOKS = "kyverno-resource-validating-webhook-cfg"
NAME = "high-priority-security"
pytestmark = pytest.mark.skipif(not KUBECONFIG, reason="set AISEC_KYVERNO_LEGACY_KUBECONFIG (kind with Kyverno 1.19 installed)")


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
    pod = copy.deepcopy(k8s.SAFE_POD)
    pod["metadata"] = {"name": name, "namespace": namespace}
    pod["spec"]["containers"][0]["securityContext"] = {"privileged": True}
    return pod


def policy(action: str, fail_open: bool = False) -> str:
    doc = yaml.safe_load(LEGACY.read_text())
    for rule in doc["spec"]["rules"]:
        rule["validate"]["failureAction"] = action
    if fail_open:
        doc["spec"]["webhookConfiguration"] = {"failurePolicy": "Ignore"}
    return yaml.safe_dump(doc)


def wait(what: str, check, seconds: int = 240):
    deadline = time.monotonic() + seconds
    while True:
        got = check()
        if got:
            return got
        assert time.monotonic() < deadline, f"timed out waiting for {what}"
        time.sleep(3)


def webhooks() -> list[tuple[str, str, str]]:
    conf = kubectl("get", "validatingwebhookconfiguration", WEBHOOKS, "-o", "json")
    if conf.returncode != 0:
        return []
    return [(w["name"], w.get("failurePolicy", ""), (w["clientConfig"].get("service") or {}).get("path", ""))
            for w in json.loads(conf.stdout).get("webhooks") or []]


@pytest.fixture(scope="module")
def audit():
    """The ClusterPolicy as the repository ships it (every rule in Audit), accepted by the cluster and known to
    Kyverno's webhook."""
    applied = kubectl("apply", "-f", str(LEGACY))
    assert applied.returncode == 0, applied.stderr
    return wait("Kyverno's webhook to know the ClusterPolicy", lambda: [w for w in webhooks() if w[0].startswith("validate.kyverno.svc")])


@pytest.fixture(scope="module")
def enforce(audit):
    """The same policy with every rule in Enforce, once Kyverno refuses a privileged pod in `default`."""
    applied = kubectl("apply", "-f", "-", stdin=policy("Enforce"))
    assert applied.returncode == 0, applied.stderr
    probe = privileged("default", "aisec-probe")

    def refused():
        proc = create(probe)
        if proc.returncode == 0:
            delete(probe)
            time.sleep(2)
        return proc if by_kyverno(proc) else None
    return wait("Kyverno to refuse a privileged pod", refused)


def test_the_cluster_accepts_the_cluster_policy_and_calls_kyverno_for_it(audit):
    got = json.loads(kubectl("get", "clusterpolicies.kyverno.io", "-o", "json").stdout)["items"]
    assert [(p["apiVersion"], p["metadata"]["name"]) for p in got] == [("kyverno.io/v1", NAME)]
    print("\nwebhooks of", WEBHOOKS, "on Kyverno", VERSION, "with the ClusterPolicy in Audit:")
    for name, failure, path in webhooks():
        print(f"  {name} | failurePolicy {failure} | {path}")
    assert k8s.cli_version("kyverno") == tuple(int(x) for x in VERSION.split(".")[:2]), "the CLI in PATH is not this Kyverno's"


def test_in_audit_recon_reads_the_policy_and_says_it_only_reports(audit):
    inv = K8sRecon(kubeconfig=KUBECONFIG).collect()
    assert inv["kyverno_version"] == VERSION and inv["kyverno_webhook"] and inv["kyverno_namespace"] == "kyverno"
    assert [(p["kind"], p["metadata"]["name"]) for p in inv["kyverno_policies"]] == [("ClusterPolicy", NAME)]
    assert not any(why.startswith("Kyverno") for why in inv["admission"].values())
    # this Kyverno runs kyverno.io policies: nothing says they are not run
    assert [i["code"] for i in inv["admission_issues"]] == ["kyverno-audit-only"], inv["admission_issues"]
    assert [f.rule_id for f in k8s_admission.parse(inv)] == ["k8s-kyverno-audit-only"]
    # the webhooks that evaluate policies are the ones recon counts: sent the pods, no object selector
    print("\nkyverno_webhooks read by recon:", json.dumps(inv["kyverno_webhooks"]))
    assert inv["kyverno_webhooks"] and all(w["name"].startswith("validate.kyverno.svc") and w["pods"] and not w["object_selector"]
                                           for w in inv["kyverno_webhooks"]), inv["kyverno_webhooks"]
    # Kyverno's own configuration was read: the default one of this release's install manifest
    default = json.loads((FIXTURES / "kyverno" / "default-config.json").read_text())
    print("resource filters as in the 1.20 default:", inv["kyverno_config"]["resource_filters"] == default["resourceFilters"])
    assert inv["kyverno_config"]["exclude_groups"] == default["excludeGroups"]
    assert "[*/*,kube-system,*]" in inv["kyverno_config"]["resource_filters"]


def test_every_risky_shape_is_refused_and_kyverno_names_the_rule(enforce):
    assert "disallow-privileged" in enforce.stderr, enforce.stderr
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
            elif name == "fzd-privileged-init":
                print("\nwhat Kyverno", VERSION, "answers for a deployment:", proc.stderr.strip()[-330:])
        else:
            api.append((name, proc.stderr.strip()[-160:]))
    print(f"\nrefused by Kyverno: {len(kyverno)}; refused by the API server's own validation: {len(api)}")
    for name, why in api:
        print(f"  API server: {name}: {why}")
    assert admitted == [], f"admitted by a cluster whose policy rejects: {admitted}"
    assert wrong == [], wrong
    assert len(kyverno) >= 20 and {n for n in kyverno if n.startswith("fzd-")}, (kyverno, api)


def test_the_compliant_pod_comes_in(enforce):
    proc = create(k8s.SAFE_POD)
    delete(k8s.SAFE_POD)
    assert proc.returncode == 0, proc.stderr


def test_a_namespace_kyverno_leaves_out_admits_what_the_policy_rejects(enforce):
    refused = create(privileged("default"))
    assert by_kyverno(refused) and "disallow-privileged" in refused.stderr, refused.stderr
    for namespace in ("kube-system", "kube-public", "kube-node-lease"):
        pod = privileged(namespace)
        proc = create(pod)
        delete(pod)
        assert proc.returncode == 0, f"{namespace}: {proc.stderr}"


def test_what_recon_says_of_each_namespace_is_what_a_dry_run_answers(enforce):
    """The inference (the cluster's objects, read by the collector, the policy run by this release's CLI) against
    the observation: an escape pod in a server-side dry run, as a service account that may create pods everywhere."""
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
    for ns, (came_in, why) in sorted(answers.items()):
        print(f"  {ns}: {'admitted' if came_in else 'refused'} | recon: {inv['admission'].get(ns, 'not protected')} | {why[:110]}")
    print("admission notes:", " | ".join(inv["admission_notes"]))
    assert "disallow-privileged" in inv["admission"].get("default", ""), inv["admission"]
    assert {ns for ns, (came_in, _) in answers.items() if not came_in} == set(inv["admission"])
    assert not answers["default"][0] and answers["kube-system"][0] and answers["kyverno"][0]
    assert inv["admission_issues"] == [] and k8s_admission.parse(inv) == []


def test_a_policy_that_rejects_and_fails_open_is_reported(enforce):
    """#314 on a kyverno.io policy: what the webhook configuration shows for webhookConfiguration.failurePolicy:
    Ignore, and what aisec recon k8s says of it."""
    applied = kubectl("apply", "-f", "-", stdin=policy("Enforce", fail_open=True))
    assert applied.returncode == 0, applied.stderr
    try:
        seen = wait("Kyverno's webhook to fail open", lambda: (e := webhooks()) and any(
            name.startswith("validate.kyverno.svc") and failure == "Ignore" for name, failure, _ in e) and e, seconds=180)
        print("\nwebhooks of", WEBHOOKS, "with a ClusterPolicy that fails open:")
        for name, failure, path in seen:
            print(f"  {name} | failurePolicy {failure} | {path}")
        inv = K8sRecon(kubeconfig=KUBECONFIG).collect()
        opened = [i for i in inv["admission_issues"] if i["code"] == "kyverno-fails-open"]
        # a kyverno.io policy fails open as a whole: the policy is named, and the webhook that carries it (with
        # no other policy, the -fail entry is gone)
        assert opened == [{"code": "kyverno-fails-open", "webhooks": ["validate.kyverno.svc-ignore"], "enforced": [NAME]}], (
            opened, inv["kyverno_webhooks"])
        assert [name for name, _, _ in seen if name.startswith("validate.kyverno.svc")] == ["validate.kyverno.svc-ignore"]
        assert "k8s-kyverno-fails-open" in [f.rule_id for f in k8s_admission.parse(inv)]
        assert "default" in inv["admission"]       # the namespaces stay counted as protected
    finally:
        kubectl("apply", "-f", "-", stdin=policy("Enforce"))


def test_what_this_kyverno_does_with_a_validating_policy(enforce):
    """This release's manifest serves the ValidatingPolicy type and its CLI runs it. Its admission controller
    refuses with it too (first seen here, not read in a document), and recon says the same of the namespace."""
    removed = kubectl("delete", "clusterpolicies.kyverno.io", NAME, "--wait=true")
    assert removed.returncode == 0, removed.stderr
    probe = privileged("default", "aisec-probe-vpol")

    def admitted():
        proc = create(probe)
        if proc.returncode == 0:
            delete(probe)
            time.sleep(2)
        return proc.returncode == 0
    wait("the pod to come in once the ClusterPolicy is gone", admitted, seconds=120)
    docs = list(yaml.safe_load_all(POLICY.read_text()))
    for doc in docs:
        doc["spec"]["validationActions"] = ["Deny"]
    applied = kubectl("apply", "-f", "-", stdin=yaml.safe_dump_all(docs))
    print(f"\nkubectl apply of the ValidatingPolicy form on Kyverno {VERSION}: exit {applied.returncode}: "
          f"{(applied.stderr or applied.stdout).strip()[-300:]}")
    refused, deadline = None, time.monotonic() + 150
    while applied.returncode == 0 and refused is None and time.monotonic() < deadline:
        proc = create(probe)
        if proc.returncode == 0:
            delete(probe)
            time.sleep(5)
        elif by_kyverno(proc):
            refused = proc
    print("a privileged pod in `default` with the ValidatingPolicy form in Deny:",
          f"refused: {refused.stderr.strip()[-300:]}" if refused else "admitted for 150 s")
    print("webhooks:", [name for name, _, _ in webhooks()])
    inv = K8sRecon(kubeconfig=KUBECONFIG).collect()
    print("recon:", inv["admission"].get("default", "default not protected"), "|", " | ".join(inv["admission_notes"]),
          "| issues:", [i["code"] for i in inv["admission_issues"]])
    assert refused is not None and 'admission webhook "vpol.validate.kyverno.svc' in refused.stderr and "disallow-privileged" in refused.stderr
    # recon says of `default` what the cluster does with it, and nothing claims the policies are not run
    assert "disallow-privileged" in inv["admission"].get("default", ""), (inv["admission"], inv["admission_notes"])
    assert inv["admission_issues"] == [] and [p["kind"] for p in inv["kyverno_policies"]] == ["ValidatingPolicy"] * len(docs)
