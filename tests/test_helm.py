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


def test_the_fragments_of_the_values_are_files_of_config_d_that_aisec_reads(tmp_path):
    """`configFragments` (#602): each entry is a file of /config/config.d/, read after aisec.yaml."""
    values = tmp_path / "values.yaml"
    values.write_text(yaml.safe_dump({"configFragments": {
        "20-agents.yaml": {"collect": [{"kind": "scan-mcp", "name": "agents-mcp", "paths": ["/data/projects"]}]},
        "9-last.yaml": {"scope": ["lab.example.com"], "collect": [{"kind": "scan-docs", "name": "docs", "paths": "/data/docs"}]}}}))
    out = subprocess.run(["helm", "template", "t", str(CHART), "-f", str(values)], capture_output=True, text=True, check=True).stdout
    docs = kinds([d for d in yaml.safe_load_all(out) if d])
    data = docs["ConfigMap"]["data"]
    assert sorted(data) == ["aisec.yaml", "config.d__20-agents.yaml", "config.d__9-last.yaml"]
    volume = next(v for v in pod_spec(docs["Deployment"])["volumes"] if v["name"] == "config")
    assert volume["configMap"]["items"] == [
        {"key": "aisec.yaml", "path": "aisec.yaml"},
        {"key": "config.d__20-agents.yaml", "path": "config.d/20-agents.yaml"},
        {"key": "config.d__9-last.yaml", "path": "config.d/9-last.yaml"}]
    for item in volume["configMap"]["items"]:                   # the files, as the pod sees them
        target = tmp_path / "config" / item["path"]
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(data[item["key"]])
    cfg = Config.load(tmp_path / "config" / "aisec.yaml")
    assert [c.get("name") or c["kind"] for c in cfg.collect] == ["intel", "recon-k8s", "agents-mcp", "docs"]
    assert cfg.scope == ["lab.example.com"]
    # a change of a fragment restarts the pod, and without fragments the volume is the whole ConfigMap, as before
    plain = kinds(render())
    annotation = lambda d: d["Deployment"]["spec"]["template"]["metadata"]["annotations"]["checksum/config"]  # noqa: E731
    assert annotation(docs) != annotation(plain)
    assert "items" not in next(v for v in pod_spec(plain["Deployment"])["volumes"] if v["name"] == "config")["configMap"]
    assert sorted(plain["ConfigMap"]["data"]) == ["aisec.yaml"]


@pytest.mark.parametrize("fragments,said", [
    ('{"bad/name.yaml":{"collect":[]}}', "is not a file name of config.d/"),
    ('{"notes.txt":{"scope":[]}}', "is not a file name of config.d/"),
    ('{"10-a.yaml":["x"]}', "must be a mapping"),
])
def test_a_fragment_of_the_values_that_cannot_be_a_file_is_refused(fragments, said):
    result = subprocess.run(["helm", "template", "t", str(CHART), "--set-json", f"configFragments={fragments}"],
                            capture_output=True, text=True)
    assert result.returncode != 0 and said in result.stderr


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
