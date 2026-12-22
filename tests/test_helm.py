"""The Helm chart (deploy/helm/aisec): restricted pods, read-only RBAC, a configuration aisec accepts, our own Kyverno
policies pass. Needs the helm CLI (and kyverno for the policy test); skipped without them."""
import shutil
import subprocess

import pytest
import yaml
from conftest import FIXTURES

from aisec.collectors.kubernetes import policies as k8s_policies
from aisec.orchestrator import Config

ROOT = FIXTURES.parents[1]
POLICY = ROOT / "policies" / "kubernetes" / "high-priority-kyverno.yml"
CHART = ROOT / "deploy" / "helm" / "aisec"
pytestmark = pytest.mark.skipif(not shutil.which("helm"), reason="helm CLI not installed")


def render(*sets: str) -> list[dict]:
    args = ["helm", "template", "t", str(CHART)]
    for s in sets:
        args += ["--set", s]
    out = subprocess.run(args, capture_output=True, text=True, check=True).stdout
    return [d for d in yaml.safe_load_all(out) if d]


def kinds(docs):
    return {d["kind"]: d for d in docs}


def pod_spec(doc):
    if doc["kind"] == "CronJob":
        return doc["spec"]["jobTemplate"]["spec"]["template"]["spec"]
    return doc["spec"]["template"]["spec"]


def test_lint_strict():
    subprocess.run(["helm", "lint", "--strict", str(CHART)], capture_output=True, text=True, check=True)


@pytest.mark.parametrize("mode,workload", [("watch", "Deployment"), ("cycle", "CronJob")])
def test_restricted_pod(mode, workload):
    docs = kinds(render(f"mode={mode}"))
    assert workload in docs and ({"Deployment", "CronJob"} - {workload}).isdisjoint(docs)
    spec = pod_spec(docs[workload])
    assert spec["securityContext"]["runAsNonRoot"] and spec["securityContext"]["seccompProfile"]["type"] == "RuntimeDefault"
    c = spec["containers"][0]
    assert c["securityContext"] == {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                    "privileged": False, "capabilities": {"drop": ["ALL"]}}
    assert {m["mountPath"] for m in c["volumeMounts"]} == {"/config", "/data", "/tmp"}
    assert c["image"] == "ghcr.io/mrwens69/aisec:" + yaml.safe_load((CHART / "Chart.yaml").read_text())["appVersion"]
    assert "--max-cycles" in c["args"] if mode == "cycle" else "--interval" in c["args"]


def test_rbac_is_read_only_and_secrets_are_opt_in():
    role = kinds(render())["ClusterRole"]
    verbs = {v for r in role["rules"] for v in r["verbs"]}
    assert verbs <= {"get", "list", "watch"}
    assert not any("*" in r["resources"] for r in role["rules"])     # scanners read a wildcard as "manage all"
    assert not any("secrets" in r["resources"] for r in role["rules"])
    # the admission check reads both Kyverno policy types: kyverno.io, and what Kyverno 1.20 and later run instead
    by_group = {g: set(r["resources"]) for r in role["rules"] for g in r["apiGroups"]}
    assert by_group["kyverno.io"] == {"clusterpolicies", "policies"}
    assert by_group["policies.kyverno.io"] == {"validatingpolicies", "namespacedvalidatingpolicies"}
    # webhook configurations, and Kubernetes' own admission policies with their bindings: read, never changed
    assert by_group["admissionregistration.k8s.io"] == {"validatingwebhookconfigurations", "validatingadmissionpolicies",
                                                        "validatingadmissionpolicybindings"}
    assert [r for r in role["rules"] if r["apiGroups"] == ["config.gatekeeper.sh"]] == [
        {"apiGroups": ["config.gatekeeper.sh"], "resources": ["configs"], "resourceNames": ["config"], "verbs": ["get"]}]
    # ConfigMaps: Kyverno's own, by name, to know what it leaves out. Never a list, never another one
    configmaps = [r for r in role["rules"] if "configmaps" in r["resources"]]
    assert configmaps == [{"apiGroups": [""], "resources": ["configmaps"], "resourceNames": ["kyverno"], "verbs": ["get"]}]
    with_secrets = kinds(render("rbac.secretNames=true"))["ClusterRole"]
    assert {"apiGroups": [""], "resources": ["secrets"], "verbs": ["list"]} in with_secrets["rules"]
    assert "ClusterRole" not in kinds(render("rbac.create=false"))


def test_namespaced_objects_name_their_namespace():
    for doc in render():
        if doc["kind"] not in ("ClusterRole", "ClusterRoleBinding"):
            assert doc["metadata"]["namespace"] == "default", doc["kind"]   # helm template's release namespace


def test_network_policy_denies_ingress():
    np = kinds(render())["NetworkPolicy"]
    assert np["spec"]["ingress"] == [] and set(np["spec"]["policyTypes"]) == {"Ingress", "Egress"}
    assert "NetworkPolicy" not in kinds(render("networkPolicy.enabled=false"))


def test_the_rendered_configuration_loads(tmp_path):
    cm = kinds(render())["ConfigMap"]
    path = tmp_path / "aisec.yaml"
    path.write_text(cm["data"]["aisec.yaml"])
    cfg = Config.load(path)                 # unknown keys or collector options would raise
    assert [c["kind"] for c in cfg.collect] == ["intel", "recon-k8s"] and cfg.collect[1]["in_cluster"] is True


def test_secret_digest_and_volume_options():
    docs = kinds(render("existingSecret=aisec-env", "image.digest=sha256:" + "0" * 64, "persistence.enabled=false"))
    c = pod_spec(docs["Deployment"])["containers"][0]
    assert c["envFrom"] == [{"secretRef": {"name": "aisec-env"}}]
    assert c["image"].endswith("@sha256:" + "0" * 64)
    assert "PersistentVolumeClaim" not in docs
    assert {"name": "data", "emptyDir": {}} in pod_spec(docs["Deployment"])["volumes"]


@pytest.mark.skipif(not shutil.which("kyverno") or bool(k8s_policies.runs(shutil.which("kyverno"), POLICY)),
                    reason="no Kyverno CLI that runs ValidatingPolicy installed (1.17 or later)")
@pytest.mark.parametrize("mode", ["watch", "cycle"])
def test_our_kyverno_policies_pass(tmp_path, mode):
    manifest = tmp_path / "chart.yaml"
    manifest.write_text(yaml.safe_dump_all(render(f"mode={mode}", "rbac.secretNames=true")))
    out = subprocess.run(["kyverno", "apply", str(POLICY),
                          "--resource", str(manifest)], capture_output=True, text=True)
    assert "fail: 0" in out.stdout and "error: 0" in out.stdout, out.stdout + out.stderr
