"""Kubernetes attack paths. Fixture: real `aisec recon k8s` inventory of the lab API server (lab/k8s/), trimmed to
the RBAC objects that can apply to its service accounts."""
import copy
import json
import os
from pathlib import Path

import pytest

from aisec import ingest
from aisec.core.models import Severity
from aisec.paths import ADMIN, FORMAT, build_graph, choke_points, inventory_findings

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "k8s-inventory.json"
NODE = "node:cluster"


@pytest.fixture
def inv():
    return json.loads(FIXTURE.read_text())


def _targets(inventory):
    return {p.target: p for p in build_graph(inventory).paths()}


def test_lab_paths(inv):
    paths = _targets(inv)
    assert paths[ADMIN].nodes == ["internet", "k8s-svc:ci/builder-ui", "pod:ci/builder", "sa:ci/ci-bot", ADMIN]
    assert paths["secret:k8s/shop/payment-api-key"].nodes == [
        "internet", "k8s-svc:shop/storefront", "pod:shop/storefront", "sa:shop/storefront", "secret:k8s/shop/payment-api-key"]
    assert paths[NODE].nodes[-2:] == ["pod:shop/debug", NODE]  # exec into the privileged pod, then escape
    assert "kubectl exec" in paths[NODE].edges[3].technique
    on_paths = {n for p in paths.values() for n in p.nodes}
    assert "pod:shop/reports" not in on_paths  # not exposed, no token mounted


def test_findings_and_fixes(inv):
    findings = {f.rule_id: f for f in inventory_findings(inv)}
    assert findings["path-to-admin"].severity == Severity.CRITICAL
    assert findings["path-to-node"].severity == Severity.CRITICAL  # node takeover
    assert findings["path-to-secret"].severity == Severity.HIGH
    assert [f.rule_id for f in ingest.load_file(FIXTURE)] == [f.rule_id for f in inventory_findings(inv)]
    fixes = {c["fix"]: c for c in choke_points(build_graph(inv), top=20)}
    assert fixes["Remove the cluster-admin binding of ci/ci-bot"]["cut"] == ["cluster admin (lab-apiserver:16443)"]
    assert fixes["Set automountServiceAccountToken: false on ci/builder if it does not call the API"]["cut"]


def _bind(inv, ns, sa, rules, scope_ns="shop", group=None):
    inv["roles"].append({"namespace": scope_ns, "name": "extra", "rules": rules})
    subject = {"kind": "Group", "name": group} if group else {"kind": "ServiceAccount", "name": sa, "namespace": ns}
    inv["role_bindings"].append({"namespace": scope_ns, "name": "extra", "subjects": [subject],
                                 "role_ref": {"kind": "Role", "name": "extra"}})


def test_rbac_semantics(inv):
    other_ns = copy.deepcopy(inv)
    other_ns["secrets"].append({"namespace": "ci", "name": "deploy-key"})
    edges = {(e.src, e.dst) for e in build_graph(other_ns).edges}
    assert ("sa:shop/storefront", "secret:k8s/ci/deploy-key") not in edges  # a RoleBinding is namespaced

    group = copy.deepcopy(inv)
    _bind(group, "", "", [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["list"]}], group="system:serviceaccounts:shop")
    edges = {(e.src, e.dst) for e in build_graph(group).edges}
    assert ("sa:shop/default", "secret:k8s/shop/payment-api-key") in edges  # every SA of the namespace

    named = copy.deepcopy(inv)
    named["role_bindings"] = []
    _bind(named, "shop", "storefront", [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"],
                                         "resourceNames": ["other"]}])
    assert "secret:k8s/shop/payment-api-key" not in _targets(named)

    escalate = copy.deepcopy(inv)
    escalate["cluster_role_bindings"] = [b for b in escalate["cluster_role_bindings"] if b["name"] != "ci-bot-admin"]
    escalate["cluster_roles"].append({"namespace": "", "name": "binder", "rules": [
        {"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["clusterrolebindings"], "verbs": ["create"]}]})
    escalate["cluster_role_bindings"].append({"namespace": "", "name": "binder", "role_ref": {"kind": "ClusterRole", "name": "binder"},
                                              "subjects": [{"kind": "ServiceAccount", "name": "ci-bot", "namespace": "ci"}]})
    assert "RBAC privilege escalation" in _targets(escalate)[ADMIN].edges[-1].technique

    creator = copy.deepcopy(inv)
    creator["role_bindings"] = []
    _bind(creator, "shop", "storefront", [{"apiGroups": [""], "resources": ["pods"], "verbs": ["create"]}])
    edges = {(e.src, e.dst): e for e in build_graph(creator).edges}
    assert ("sa:shop/storefront", NODE) in edges and ("sa:shop/storefront", "sa:shop/reports") in edges


class _Resp:
    def __init__(self, data, status=200):
        self.data, self.status_code = data, status

    def raise_for_status(self):
        pass

    def json(self):
        return self.data


class FakeApi:
    def __init__(self):
        self.calls, self.headers, self.cert = [], {}, None

    def get(self, url, params=None, timeout=None, verify=None, headers=None):
        self.calls.append((url, headers))
        if url.endswith("/api/v1/secrets"):
            assert headers and "PartialObjectMetadataList" in headers["Accept"]  # never the secret data
            return _Resp({"items": [{"metadata": {"namespace": "shop", "name": "k"}}]})
        return _Resp({"items": []}, 404 if "ingresses" in url else 200)


def test_recon_lists_secrets_as_metadata_and_reads_kubeconfig(tmp_path):
    from aisec.collectors.kubernetes.recon import K8sRecon

    api = FakeApi()
    inv = K8sRecon(api="http://127.0.0.1:8001", session=api).collect()
    assert inv["secrets"] == [{"namespace": "shop", "name": "k"}] and inv["cloud"] == "kubernetes"

    cfg = tmp_path / "kubeconfig"
    cfg.write_text("""
apiVersion: v1
clusters: [{name: c, cluster: {server: "https://10.0.0.1:6443", insecure-skip-tls-verify: true}}]
users: [{name: u, user: {token: abc}}, {name: e, user: {exec: {command: aws}}}]
contexts: [{name: lab, context: {cluster: c, user: u}}, {name: eks, context: {cluster: c, user: e}}]
current-context: lab
""")
    recon = K8sRecon(kubeconfig=str(cfg), session=FakeApi())
    assert recon.server == "https://10.0.0.1:6443" and recon.verify is False
    assert recon.session.headers["Authorization"] == "Bearer abc"
    with pytest.raises(ValueError, match="kubectl proxy"):
        K8sRecon(kubeconfig=str(cfg), context="eks", session=FakeApi())


def test_admission_removes_create_pods_to_node(inv):
    edges = {(e.src, e.dst): e for e in build_graph(inv).edges}
    assert ("sa:jobs/runner", NODE) not in edges  # Pod Security baseline enforced on jobs
    assert ("sa:jobs/runner", "sa:jobs/default") in edges  # admission does not restrict serviceAccountName
    assert ("pod:shop/debug", NODE) in edges  # running pods are not re-checked by admission

    unknown = copy.deepcopy(inv)
    del unknown["admission"]
    edge = {(e.src, e.dst): e for e in build_graph(unknown).edges}[("sa:jobs/runner", NODE)]
    assert "admission not evaluated" in edge.technique

    cluster_wide = copy.deepcopy(inv)
    cluster_wide["cluster_roles"].append({"namespace": "", "name": "pods", "rules": [
        {"apiGroups": [""], "resources": ["pods"], "verbs": ["create"]}]})
    cluster_wide["cluster_role_bindings"].append({"namespace": "", "name": "pods", "role_ref": {"kind": "ClusterRole", "name": "pods"},
                                                  "subjects": [{"kind": "ServiceAccount", "name": "runner", "namespace": "jobs"}]})
    edge = {(e.src, e.dst): e for e in build_graph(cluster_wide).edges}[("sa:jobs/runner", NODE)]
    assert "any namespace" in edge.technique  # ci and shop are not protected
    cluster_wide["admission"] = {n["name"]: "Pod Security 'restricted' enforced" for n in cluster_wide["namespaces"]}
    assert ("sa:jobs/runner", NODE) not in {(e.src, e.dst) for e in build_graph(cluster_wide).edges}


POLICIES = Path(__file__).resolve().parents[1] / "policies" / "kubernetes"


def _policy(action: str) -> dict:
    """The ClusterPolicy for Kyverno 1.19 and older, with every rule in the given mode."""
    import yaml
    pol = yaml.safe_load((POLICIES / "legacy" / "high-priority-kyverno-clusterpolicy.yml").read_text())
    for rule in pol["spec"]["rules"]:
        rule.get("validate", {})["failureAction"] = action
    return pol


def _validating(action: str) -> list[dict]:
    """The ValidatingPolicies Kyverno 1.20 and later run, with the given validation action."""
    import yaml
    docs = list(yaml.safe_load_all((POLICIES / "high-priority-kyverno.yml").read_text()))
    for doc in docs:
        doc["spec"]["validationActions"] = [action]
    return docs


def test_admission_evaluation_rules(monkeypatch):
    from aisec.collectors.kubernetes import admission

    monkeypatch.setattr(admission, "find_kyverno", lambda: None)
    inv = {"namespaces": [{"name": "a", "labels": {admission.PSA_LABEL: "restricted"}}, {"name": "b", "labels": {}},
                          {"name": "c", "labels": {admission.PSA_LABEL: "privileged"}}]}
    assert admission.evaluate(inv) == ({"a": "Pod Security 'restricted' enforced"}, [])
    enforce = {**inv, "kyverno_policies": [_policy("Enforce")]}
    assert "no Kyverno resource webhook" in admission.evaluate(enforce)[1][0]
    audit = {**inv, "kyverno_policies": [_policy("Audit")], "kyverno_webhook": True}
    assert "Audit mode" in admission.evaluate(audit)[1][0]  # the repo policy ships in Audit
    assert any("kyverno CLI not installed" in n for n in admission.evaluate({**enforce, "kyverno_webhook": True})[1])
    assert "disallow-privileged" in admission.enforced_rules([_policy("Enforce")])
    # a ValidatingPolicy is its own control: enforced when its validationActions has Deny
    assert admission.enforced_rules(_validating("Audit")) == set()                 # how the repository ships them
    assert len(admission.enforced_rules(_validating("Deny"))) == 10
    assert "disallow-host-path" in admission.enforced_rules(_validating("Deny"))
    assert "Audit mode" in admission.evaluate({**inv, "kyverno_policies": _validating("Audit"), "kyverno_webhook": True})[1][0]
    assert "kyverno CLI not installed" in admission.evaluate({**inv, "kyverno_policies": _validating("Deny"),
                                                              "kyverno_webhook": True})[1][0]


def test_kyverno_io_policies_stop_nothing_on_a_kyverno_that_no_longer_runs_them(monkeypatch):
    from aisec.collectors.kubernetes import admission
    from aisec.collectors.kubernetes.recon import kyverno_version

    # the version is the tag of the admission controller's image, whatever the registry; the other controllers
    # of Kyverno have their own images
    pod = lambda *images: {"images": list(images)}  # noqa: E731
    assert kyverno_version([pod("ghcr.io/kyverno/kyverno:v1.20.0", "ghcr.io/kyverno/kyvernopre:v1.20.0")]) == "1.20.0"
    assert kyverno_version([pod("registry.example.com/mirror/kyverno/kyverno:v1.15.2")]) == "1.15.2"
    assert kyverno_version([pod("ghcr.io/kyverno/background-controller:v1.20.0"), pod("nginx:1.27")]) == ""
    assert kyverno_version([pod("ghcr.io/kyverno/kyverno@sha256:" + "a" * 64)]) == ""            # pinned by digest alone
    assert kyverno_version([pod("ghcr.io/kyverno/kyverno:v1.19.4"), pod("ghcr.io/kyverno/kyverno:v1.20.0")]) == ""

    monkeypatch.setattr(admission, "find_kyverno", lambda: None)
    inv = {"namespaces": [{"name": "b", "labels": {}}], "kyverno_webhook": True, "kyverno_policies": [_policy("Enforce")]}
    # Kyverno 1.20 in the cluster: the ClusterPolicy is not run, in Enforce or not. Nothing is protected, and it is said
    blocked, notes = admission.evaluate({**inv, "kyverno_version": "1.20.0"})
    assert blocked == {} and len(notes) == 1
    assert notes[0].startswith("1 kyverno.io policy is installed (ClusterPolicy, Policy), and Kyverno 1.20.0 runs in the cluster")
    assert notes[0].endswith("They stop nothing: migrate them to ValidatingPolicy")
    # the same with ValidatingPolicies next to it: those are what counts (no CLI here, so they are an upper bound)
    blocked, notes = admission.evaluate({**inv, "kyverno_version": "1.21.3", "kyverno_policies": [_policy("Enforce"), *_validating("Deny")]})
    assert blocked == {} and "stop nothing" in notes[0] and "kyverno CLI not installed" in notes[1]
    # Kyverno 1.19 and older still runs them
    assert not any("stop nothing" in n for n in admission.evaluate({**inv, "kyverno_version": "1.19.4"})[1])
    # the version was not read: they are counted, and that is said
    assert any("the version of the Kyverno that runs in the cluster was not read" in n for n in admission.evaluate(inv)[1])
    assert not any("was not read" in n for n in admission.evaluate({**inv, "kyverno_policies": [_policy("Audit")]})[1])


@pytest.mark.skipif(not __import__("shutil").which("kyverno"), reason="kyverno CLI not installed")
def test_admission_with_kyverno_cli():
    """Each policy type is evaluated by a Kyverno CLI that runs it: the one installed here decides which."""
    from aisec.collectors.kubernetes import admission
    from aisec.collectors.kubernetes import policies as k8s_policies

    version = k8s_policies.cli_version("kyverno")
    runs_new, runs_old = version >= k8s_policies.VALIDATING_SINCE, version < k8s_policies.LEGACY_UNTIL
    base = {"namespaces": [{"name": "b", "labels": {}}], "kyverno_webhook": True}

    def partial(policies):       # the same policies without the control on hostPath
        if policies[0]["kind"] == "ClusterPolicy":
            only = _policy("Enforce")
            only["spec"]["rules"] = [r for r in only["spec"]["rules"] if r["name"] != "disallow-host-path"]
            return [only]
        return [p for p in policies if p["metadata"]["name"] != "disallow-host-path"]

    # a CLI before 1.17 only runs kyverno.io policies, one from 1.20 only policies.kyverno.io ones, the others both
    for policies, runs in ((_validating("Deny"), runs_new), ([_policy("Enforce")], runs_old)):
        blocked, notes = admission.evaluate({**base, "kyverno_policies": policies})
        if runs:
            assert set(blocked) == {"b"} and "disallow-privileged" in blocked["b"] and "disallow-host-path" in blocked["b"]
            assert not any("not evaluated" in n for n in notes)
            assert admission.evaluate({**base, "kyverno_policies": partial(policies)})[0] == {}  # hostPath still lets the pod out
        else:       # not counted as protection, and said
            assert blocked == {} and any("not evaluated: the installed kyverno CLI does not run that policy type" in n for n in notes)
    # both types installed: what this CLI runs protects the namespace, what it does not run is said
    blocked, notes = admission.evaluate({**base, "kyverno_policies": [_policy("Enforce"), *_validating("Deny")]})
    assert set(blocked) == {"b"} and any("not evaluated" in n for n in notes) == (not (runs_new and runs_old))


@pytest.mark.skipif(not os.getenv("AISEC_K8S_KUBECONFIG"), reason="set AISEC_K8S_KUBECONFIG to the lab API server")
def test_recon_against_the_lab_api_server():
    from aisec.collectors.kubernetes.recon import K8sRecon

    inv = K8sRecon(kubeconfig=os.environ["AISEC_K8S_KUBECONFIG"]).collect()
    assert "lab-only-not-a-real-key" not in json.dumps(inv)
    assert {ADMIN, NODE, "secret:k8s/shop/payment-api-key"} <= set(_targets(inv))
    assert inv["admission"].get("jobs") == "Pod Security 'baseline' enforced"


def test_triage_bonus_for_findings_on_k8s_paths(inv):
    from aisec.core.models import Finding
    from aisec.core.triage import TriageAgent
    from aisec.paths import annotate

    paths = inventory_findings(inv)
    on_path = Finding(source="kyverno", rule_id="disallow-privileged", title="privileged pod", severity=Severity.HIGH,
                      resource="Pod/shop/debug")
    unrelated = Finding(source="kyverno", rule_id="require-limits", title="no limits", severity=Severity.HIGH,
                        resource="Pod/default/debug")  # same name, other namespace
    assert annotate(paths + [on_path, unrelated]) == 1
    assert on_path.raw["attack_path_critical"] and "attack_paths" not in unrelated.raw
    (_, assessment), = TriageAgent().run([on_path])
    assert any("attack path" in r and "(+25)" in r for r in assessment.reasons)


# ---------------------------------------------------------------- EKS: Kubernetes <-> AWS in one graph
ISSUER = "oidc.eks.eu-west-1.amazonaws.com/id/AISECLAB00000000000000000000000"


def _aws(hop_limit=2, sub="system:serviceaccount:shop:storefront", tokens_required=True):
    trust = {"Effect": "Allow", "Action": "sts:AssumeRoleWithWebIdentity",
             "Principal": {"Federated": f"arn:aws:iam::123456789012:oidc-provider/{ISSUER}"},
             "Condition": {"StringEquals": {f"{ISSUER}:aud": "sts.amazonaws.com", **({f"{ISSUER}:sub": sub} if sub else {})}}}
    return {
        "format": FORMAT, "cloud": "aws", "account": "123456789012", "region": "eu-west-1",
        "security_groups": [],
        "instances": [{"id": "i-0node", "name": "eks-node", "security_groups": [], "public_ip": "",
                       "imds_v1": not tokens_required, "hop_limit": hop_limit, "private_ip": "172.31.0.10",
                       "private_dns": "ip-172-31-0-10.eu-west-1.compute.internal", "role": "eks-node"}],
        "roles": [
            {"name": "storefront-irsa", "arn": "arn:aws:iam::123456789012:role/storefront-irsa", "trust": [trust],
             "statements": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::payment-records/*"}]},
            {"name": "eks-node", "arn": "arn:aws:iam::123456789012:role/eks-node",
             "trust": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}],
             "statements": [{"Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": "*"}]},
        ],
        "users": [], "buckets": [{"name": "payment-records", "arn": "arn:aws:s3:::payment-records"}],
        "secrets": [{"name": "orders-db-master", "arn": "arn:aws:secretsmanager:eu-west-1:123456789012:secret:orders-db"}],
    }


def test_eks_bridge_irsa_and_node_role(inv):
    from aisec.paths import K8S_ADMIN, combine

    g = build_graph(combine([_aws(), inv]))
    edges = {(e.src, e.dst): e for e in g.edges}
    assert "IRSA" in edges[("sa:shop/storefront", "role:storefront-irsa")].technique
    imds = edges[("pod:shop/reports", "role:eks-node")]
    assert "hop limit 2" in imds.technique and imds.remedy["actions"][0] == {"type": "set-metadata-access", "hop-limit": 1}
    assert ("node:cluster", "role:eks-node") in edges  # root on the node
    paths = {p.target: p for p in g.paths()}
    assert {ADMIN, K8S_ADMIN} <= g.admins() and K8S_ADMIN in paths  # account admin and cluster admin both targets
    assert paths["bucket:payment-records"].nodes[-3:] == ["sa:shop/storefront", "role:storefront-irsa",
                                                          "bucket:payment-records"]
    assert paths["secret:orders-db-master"].nodes[-2:] == ["role:eks-node", "secret:orders-db-master"]
    findings = {f.resource: f for f in inventory_findings(combine([_aws(), inv]))}
    assert findings["cluster admin (lab-apiserver:16443)"].rule_id == "path-to-admin"


def test_eks_bridge_needs_a_matching_trust_and_a_reachable_metadata_service(inv):
    from aisec.paths import combine, irsa_trust

    other_sa = build_graph(combine([_aws(sub="system:serviceaccount:shop:reports"), inv]))
    assert ("sa:shop/storefront", "role:storefront-irsa") not in {(e.src, e.dst) for e in other_sa.edges}
    role = _aws(sub=None)["roles"][0]
    assert "no sub condition" in irsa_trust(role, "https://" + ISSUER, "shop", "anything")
    assert irsa_trust(_aws()["roles"][0], "https://oidc.eks.eu-west-1.amazonaws.com/id/OTHER", "shop", "storefront") is None
    assert "issuer unknown" in irsa_trust(_aws()["roles"][0], "", "shop", "storefront")

    locked = build_graph(combine([_aws(hop_limit=1), inv]))
    edges = {(e.src, e.dst) for e in locked.edges}
    assert ("pod:shop/reports", "role:eks-node") not in edges  # IMDSv2 + hop limit 1: pods cannot reach it
    assert ("node:cluster", "role:eks-node") in edges  # root on the node still can

    v1 = {(e.src, e.dst): e for e in build_graph(combine([_aws(hop_limit=1, tokens_required=False), inv])).edges}
    assert "IMDSv1" in v1[("pod:shop/reports", "role:eks-node")].technique
    assert v1[("pod:shop/reports", "role:eks-node")].remedy["actions"][0] == {"type": "set-metadata-access",
                                                                                 "tokens": "required"}
    both = {(e.src, e.dst): e for e in build_graph(combine([_aws(hop_limit=3, tokens_required=False), inv])).edges}
    assert set(both[("pod:shop/reports", "role:eks-node")].remedy["actions"][0]) == {"type", "tokens", "hop-limit"}

    with pytest.raises(ValueError):
        combine([inv, inv])


def test_eks_pod_identity_association(inv):
    from aisec.paths import combine

    aws = _aws(sub="system:serviceaccount:other:sa")
    aws["eks_clusters"] = [{"name": "shop", "endpoint": "https://lab-apiserver:16443", "oidc_issuer": "",
                            "pod_identity": [{"namespace": "shop", "service_account": "storefront",
                                              "role_arn": "arn:aws:iam::123456789012:role/storefront-irsa"}]}]
    inv = copy.deepcopy(inv)
    for sa in inv["service_accounts"]:
        sa["role_arn"] = ""
    edge = {(e.src, e.dst): e for e in build_graph(combine([aws, inv])).edges}[("sa:shop/storefront", "role:storefront-irsa")]
    assert "Pod Identity" in edge.technique
    aws["eks_clusters"][0]["endpoint"] = "https://another-cluster:443"
    assert ("sa:shop/storefront", "role:storefront-irsa") not in {(e.src, e.dst) for e in build_graph(combine([aws, inv])).edges}


def test_imds_remedy_is_a_valid_custodian_policy(inv, tmp_path):
    import shutil
    import subprocess

    from aisec.paths import combine, custodian_policy

    path = next(f for f in inventory_findings(combine([_aws(), inv])) if f.resource == "secret orders-db-master")
    fix, policy = custodian_policy(path)
    assert "hop limit 1" in fix and "i-0node" in policy
    if shutil.which("custodian"):
        (tmp_path / "p.yml").write_text(policy)
        proc = subprocess.run(["custodian", "validate", str(tmp_path / "p.yml")], capture_output=True, text=True)
        assert proc.returncode == 0, proc.stderr[-800:]


@pytest.mark.skipif(not (os.getenv("AISEC_MOTO_ENDPOINT") and __import__("shutil").which("custodian")),
                    reason="set AISEC_MOTO_ENDPOINT and install Cloud Custodian")
def test_break_the_pod_to_node_role_path_on_moto(inv, tmp_path, monkeypatch):
    """Kubernetes fixture + moto lab: a pod reaches the node role through IMDS (hop limit 2). The approved
    Custodian proposal sets hop limit 1, the executor verifies it, and the pod -> node role move is gone."""
    import subprocess

    import requests

    from aisec.collectors.cloud.aws import AwsRecon
    from aisec.core.kb import KnowledgeBase
    from aisec.paths import combine
    from aisec.remediations.custodian import CustodianExecutor
    from aisec.remediations.proposals import RemediationAgent

    endpoint = os.environ["AISEC_MOTO_ENDPOINT"]
    requests.post(f"{endpoint}/moto-api/reset", timeout=30).raise_for_status()
    subprocess.run(["uv", "run", "--no-project", "--with", "boto3", "python", "-I",
                    str(Path(__file__).resolve().parents[1] / "lab/aws/seed_moto.py"), endpoint],
                   check=True, capture_output=True)
    for k, v in {"AWS_ENDPOINT_URL": endpoint, "AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing",
                 "AWS_DEFAULT_REGION": "eu-west-1"}.items():
        monkeypatch.setenv(k, v)
    aws = AwsRecon(region="eu-west-1", endpoint=endpoint).collect()
    assert "lab-only-not-a-real-token" not in json.dumps(aws)
    path = next(f for f in inventory_findings(combine([aws, inv])) if f.resource == "secret ci/registry-credentials")
    assert any("node role eks-node from the metadata service (IMDSv1)" in e["technique"] for e in path.raw["edges"])
    before = path.raw["cost"]
    assert (path.raw["edges"][0].get("remedy") or {}).get("kind") == "kubernetes"  # first fixable step: the NodePort
    path.raw["edges"] = [e for e in path.raw["edges"] if (e.get("remedy") or {}).get("kind") != "kubernetes"]  # IMDS

    kb = KnowledgeBase(tmp_path / "kb.db")
    kb.record_findings(kb.start_run({"attack-path"}), [path])
    pid = kb.save_proposal(1, RemediationAgent().propose(path))
    kb.decide(pid, approve=True, who="test")
    result = CustodianExecutor(kb, tmp_path / "out", region="eu-west-1").apply(pid, execute=True)
    assert result["status"] == "applied-verified", json.dumps(result)

    after = build_graph(combine([AwsRecon(region="eu-west-1", endpoint=endpoint).collect(), inv]))
    assert not any(e.dst == "role:eks-node" and e.src.startswith("pod:") for e in after.edges)
    assert next(p for p in after.paths() if p.target == "secret:ci/registry-credentials").cost > before  # escape needed


# ---------------------------------------------------------------- NetworkPolicies
def test_network_policies_cut_service_and_metadata_moves(inv):
    from aisec.paths import combine

    assert inv["network_policy_enforcer"] == "Calico"  # detected from the kube-system DaemonSet
    edges = {(e.src, e.dst) for e in build_graph(combine([_aws(), inv])).edges}
    assert ("internet", "k8s-svc:shop/admin-ui") in edges
    assert ("k8s-svc:shop/admin-ui", "pod:shop/admin") not in edges  # ingress only from pods of the namespace
    assert ("pod:shop/storefront", "role:eks-node") not in edges  # egress to 169.254.169.254 excluded
    assert ("pod:shop/admin", "role:eks-node") in edges  # no egress policy on that pod

    ignored = copy.deepcopy(inv)
    ignored["network_policy_enforcer"] = ""  # a CNI that does not enforce them: the policies change nothing
    edges = {(e.src, e.dst) for e in build_graph(combine([_aws(), ignored])).edges}
    assert {("k8s-svc:shop/admin-ui", "pod:shop/admin"), ("pod:shop/storefront", "role:eks-node")} <= edges


def test_network_policy_rules():
    from aisec.paths import netpol

    pod = {"namespace": "a", "name": "p", "labels": {"app": "web", "tier": "front"}}
    inv = {"network_policy_enforcer": "Cilium", "network_policies": []}
    assert netpol.ingress_from_outside(inv, pod, False) == (True, "")  # not isolated
    deny = {"namespace": "a", "name": "deny", "pod_selector": {}, "policy_types": ["Ingress", "Egress"],
            "ingress": [], "egress": []}
    inv["network_policies"] = [deny]
    assert netpol.ingress_from_outside(inv, pod, False) == (False, "a/deny")
    assert netpol.egress_to(inv, pod) == (False, "a/deny")
    assert netpol.egress_to(inv, {**pod, "host_network": True})[0]  # host network: not subject to policies
    inv["network_policies"].append({"namespace": "a", "name": "lb", "pod_selector": {"matchExpressions": [
        {"key": "tier", "operator": "In", "values": ["front"]}]}, "policy_types": ["Ingress"],
        "ingress": [{"from": [{"ipBlock": {"cidr": "10.0.0.0/8"}}]}]})
    assert netpol.ingress_from_outside(inv, pod, False)[0]  # ipBlock: SNAT'd load balancer traffic may match
    inv["network_policies"].append({"namespace": "a", "name": "dns", "pod_selector": {}, "policy_types": ["Egress"],
                                    "egress": [{"ports": [{"port": 53, "protocol": "UDP"}]},
                                               {"to": [{"ipBlock": {"cidr": "169.254.0.0/16"}}],
                                                "ports": [{"port": 80}]}]})
    assert netpol.egress_to(inv, pod)[0]  # 169.254.0.0/16 on port 80 includes the metadata service
    assert not netpol.selector_matches({"matchExpressions": [{"key": "app", "operator": "NotIn", "values": ["web"]}]},
                                       pod["labels"])
    assert netpol.detect_enforcer([{"name": "kube-proxy", "containers": ["kube-proxy"]}]) == ""
    assert netpol.detect_enforcer([{"name": "anetd", "containers": ["cilium-agent"]}]) == "GKE Dataplane V2"


def _aws_node(*args):
    """The aws-node DaemonSet as the manifest of amazon-vpc-cni-k8s names its containers."""
    return [{"name": "aws-node", "containers": ["aws-node", "aws-eks-nodeagent"],
             "args": {"aws-node": [], "aws-eks-nodeagent": ["--enable-ipv6=false", *args]}}]


@pytest.mark.parametrize("args, enforced", [
    (["--enable-network-policy=false"], False),  # as Amazon ships it
    (["--enable-network-policy=true"], True),
    (['--enable-network-policy="true"'], True),
    ([], False),
])
def test_the_amazon_agent_only_counts_when_it_is_turned_on(args, enforced):
    from aisec.paths import netpol

    ds = _aws_node(*args)
    assert bool(netpol.detect_enforcer(ds)) is enforced
    if not enforced:
        assert "not turned on (--enable-network-policy=true)" in netpol.turned_off(ds)


# what K3s v1.34.13 wrote in k3s.io/node-args, and whether it then set its rules (read with iptables-save)
@pytest.mark.parametrize("node_args, enforced", [
    ('["server","--disable","traefik"]', True),
    ('["server","--disable","traefik","--disable-network-policy"]', False),
    ('["server","--disable","traefik","--disable-network-policy","true"]', False),  # from its configuration file
    ('["server","--disable","traefik","--disable-network-policy","false"]', True),
])
def test_k3s_enforces_the_policies_unless_a_server_turns_it_off(node_args, enforced):
    from aisec.paths import netpol

    nodes = [{"annotations": {"k3s.io/node-args": node_args}}, {"annotations": {"k3s.io/node-args": '["agent"]'}}]
    assert netpol.detect_enforcer([], nodes) == ("K3s" if enforced else "")
    assert bool(netpol.turned_off([], nodes)) is not enforced


@pytest.mark.parametrize("annotations", [{}, {"k3s.io/node-args": "not json"}, {"k3s.io/node-args": '["agent"]'},
                                         {"k3s.io/node-args": '{"server": 1}'}])
def test_a_node_that_does_not_say_how_its_server_was_started_proves_nothing(annotations):
    from aisec.paths import netpol

    assert netpol.detect_enforcer([], [{"annotations": annotations}]) == ""
    assert netpol.turned_off([], [{"annotations": annotations}]) == ""


def test_the_inventory_says_that_the_component_is_there_but_turned_off():
    from aisec.collectors.kubernetes.recon import K8sRecon

    policy = {"metadata": {"namespace": "shop", "name": "deny"}, "spec": {"podSelector": {}, "policyTypes": ["Ingress"]}}
    containers = [{"name": "aws-node"}, {"name": "aws-eks-nodeagent", "args": ["--enable-network-policy=false"]}]

    daemonset = {"metadata": {"name": "aws-node"}, "spec": {"template": {"spec": {"containers": containers}}}}

    class Api(FakeApi):
        def get(self, url, **kwargs):
            items = {"networkpolicies": [policy], "daemonsets": [daemonset]}.get(url.rsplit("/", 1)[-1])
            return _Resp({"items": items}) if items else super().get(url, **kwargs)

    off = K8sRecon(api="http://127.0.0.1:8001", session=Api()).collect()
    assert off["network_policy_enforcer"] == ""
    assert any("not turned on" in n and "they protect nothing" in n for n in off["admission_notes"])
    containers[1]["args"] = ["--enable-network-policy=true"]
    on = K8sRecon(api="http://127.0.0.1:8001", session=Api()).collect()
    assert on["network_policy_enforcer"] == "AWS VPC CNI network policy agent"
    assert not any("NetworkPolicies found" in n for n in on["admission_notes"])


# ---------------------------------------------------------------- Kubernetes fix loop
def test_kubernetes_plans_from_paths(inv):
    from aisec.paths import custodian_policy, kubernetes_plan
    from aisec.remediations.proposals import RemediationAgent

    admin = next(f for f in inventory_findings(inv) if f.resource.startswith("cluster admin"))
    fix, text = kubernetes_plan(admin)
    plan = json.loads(text)
    assert plan["cluster"] == "lab-apiserver:16443" and fix.startswith("Make ci/builder-ui ClusterIP")
    assert plan["operations"] == [{"op": "service-cluster-ip", "namespace": "ci", "name": "builder-ui"}]
    assert plan["verify"] == {"from": "internet", "to": "k8s-svc:ci/builder-ui"}
    assert custodian_policy(admin) is None
    proposal = RemediationAgent().propose(admin)
    assert proposal.policy_kind == "kubernetes" and proposal.destructive

    binding = next(e for e in admin.raw["edges"] if e["to"] == ADMIN)["remedy"]["operations"]
    assert binding == [{"op": "remove-binding-subject", "binding_kind": "ClusterRoleBinding", "name": "ci-bot-admin",
                        "subject": {"kind": "ServiceAccount", "name": "ci-bot", "namespace": "ci"}}]

    hostile = copy.deepcopy(admin)
    hostile.raw["edges"][0]["remedy"]["operations"][0]["name"] = "x/../../apis/rbac.authorization.k8s.io/v1"
    assert kubernetes_plan(hostile) is None  # never sent to the API

    running = copy.deepcopy(inv)
    for sa in running["service_accounts"]:
        if sa["name"] == "ci-bot":
            sa["automount"] = False  # changed after the pod started: its token is still mounted
    assert ("pod:ci/builder", "sa:ci/ci-bot") in {(e.src, e.dst) for e in build_graph(running).edges}


def test_kubernetes_executor_refuses_other_clusters_and_unapproved_plans(inv, tmp_path):
    from aisec.core.kb import KnowledgeBase
    from aisec.remediations.custodian import ExecutionRefused
    from aisec.remediations.kubernetes import KubernetesExecutor
    from aisec.remediations.proposals import RemediationAgent

    admin = next(f for f in inventory_findings(inv) if f.resource.startswith("cluster admin"))
    kb = KnowledgeBase(tmp_path / "kb.db")
    kb.record_findings(kb.start_run({"attack-path"}), [admin])
    pid = kb.save_proposal(1, RemediationAgent().propose(admin))

    class Recon:
        server, verify, session = "https://prod-cluster:443", True, None

    with pytest.raises(ExecutionRefused, match="computed for cluster"):
        KubernetesExecutor(kb, Recon()).apply(pid)
    Recon.server = "https://lab-apiserver:16443"
    with pytest.raises(ExecutionRefused, match="approve it first"):
        KubernetesExecutor(kb, Recon()).apply(pid, execute=True)


@pytest.mark.skipif(not os.getenv("AISEC_K8S_KUBECONFIG"), reason="set AISEC_K8S_KUBECONFIG to the lab API server")
def test_kubernetes_fix_loop_on_the_lab(tmp_path):
    """Real API server: the approved plans make the CI UI ClusterIP, then remove ci-bot's cluster-admin binding;
    each is dry-run on the server first and verified by a fresh inventory. The lab is restored afterwards."""
    from aisec.collectors.kubernetes.recon import K8sRecon
    from aisec.core.kb import KnowledgeBase
    from aisec.remediations.kubernetes import KubernetesExecutor
    from aisec.remediations.proposals import RemediationAgent

    recon = K8sRecon(kubeconfig=os.environ["AISEC_K8S_KUBECONFIG"])
    svc = f"{recon.server}/api/v1/namespaces/ci/services/builder-ui"
    crb = f"{recon.server}/apis/rbac.authorization.k8s.io/v1/clusterrolebindings"
    kb = KnowledgeBase(tmp_path / "kb.db")
    executor = KubernetesExecutor(kb, recon)
    try:
        admin = next(f for f in inventory_findings(recon.collect()) if f.resource.startswith("cluster admin"))
        kb.record_findings(kb.start_run({"attack-path"}), [admin])
        pid = kb.save_proposal(1, RemediationAgent().propose(admin))
        assert executor.apply(pid)["dryrun"] == ["type -> ClusterIP"]
        assert recon.session.get(svc, verify=recon.verify).json()["spec"]["type"] == "NodePort"  # dry-run only
        kb.decide(pid, approve=True, who="test")
        assert executor.apply(pid, execute=True)["status"] == "applied-verified"

        admin.raw["edges"] = [e for e in admin.raw["edges"] if e["to"] == ADMIN]  # the binding step
        pid = kb.save_proposal(1, RemediationAgent().propose(admin))
        assert executor.apply(pid)["dryrun"] == ["binding deleted (no other subject)"]
        assert recon.session.get(f"{crb}/ci-bot-admin", verify=recon.verify).status_code == 200  # dry-run only
        kb.decide(pid, approve=True, who="test")
        result = executor.apply(pid, execute=True)
        assert result["applied"] == ["binding deleted (no other subject)"] and result["status"] == "applied-verified"
        assert ADMIN not in {p.target for p in build_graph(recon.collect()).paths()}
    finally:
        recon.session.patch(svc, data=json.dumps({"spec": {"type": "NodePort"}}), verify=recon.verify,
                            headers={"Content-Type": "application/merge-patch+json"})
        recon.session.post(crb, verify=recon.verify, json={
            "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
            "metadata": {"name": "ci-bot-admin"},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "cluster-admin"},
            "subjects": [{"kind": "ServiceAccount", "name": "ci-bot", "namespace": "ci"}]})


def test_remove_subject_keeps_the_others_and_is_conditional():
    from aisec.remediations.kubernetes import KubernetesExecutor

    calls = []

    class Resp:
        def __init__(self, data=None, status=200):
            self.data, self.status_code = data, status

        def json(self):
            return self.data

        def raise_for_status(self):
            pass

    class Session:
        def get(self, url, **kw):
            return Resp({"metadata": {"resourceVersion": "42"}, "subjects": [
                {"kind": "ServiceAccount", "name": "ci-bot", "namespace": "ci"}, {"kind": "Group", "name": "ops"}]})

        def request(self, method, url, **kw):
            calls.append((method, url, kw["params"], json.loads(kw["data"])))
            return Resp()

    class Recon:
        server, verify, session = "https://lab:6443", True, Session()

    op = {"op": "remove-binding-subject", "binding_kind": "RoleBinding", "namespace": "ci", "name": "deployers",
          "subject": {"kind": "ServiceAccount", "name": "ci-bot", "namespace": "ci"}}
    assert KubernetesExecutor(None, Recon())._run(op, dry_run=True) == "subject removed (1 left)"
    method, url, params, body = calls[0]
    assert method == "PATCH" and url.endswith("/namespaces/ci/rolebindings/deployers") and params == {"dryRun": "All"}
    assert body == [{"op": "test", "path": "/metadata/resourceVersion", "value": "42"},
                    {"op": "replace", "path": "/subjects", "value": [{"kind": "Group", "name": "ops"}]}]


def test_one_proposal_for_a_fix_shared_by_several_paths(inv, tmp_path):
    from aisec.core.kb import KnowledgeBase
    from aisec.remediations.proposals import RemediationAgent

    kb = KnowledgeBase(tmp_path / "kb.db")
    paths = inventory_findings(inv)
    kb.record_findings(kb.start_run({"attack-path"}), paths)
    proposals = [RemediationAgent().propose(f) for f in paths]
    for prop in proposals:
        prop.status = "pending-approval"  # as RemediationAgent.run sets it for destructive fixes
    ids = [kb.save_proposal(1, prop) for prop in proposals]
    storefront = [i for i, f in zip(ids, paths) if "shop/storefront" in f.location]
    assert len(storefront) == 2 and len(set(storefront)) == 1  # node and secret paths: same first fix
    assert len(set(ids)) == 2
    merged = kb.get_proposal(storefront[0])
    assert len(merged["also_for"]) == 1
    assert len(kb.proposals("pending-approval")) == 2


# ---------------------------------------------------------------- #42: namespaceSelector, Gatekeeper, ingress ports
@pytest.mark.skipif(not __import__("shutil").which("kyverno"), reason="kyverno CLI not installed")
def test_kyverno_namespace_selector_rules_are_evaluated():
    from aisec.collectors.kubernetes import admission
    from aisec.collectors.kubernetes import policies as k8s_policies

    selector = {"matchLabels": {"env": "prod"}}
    if k8s_policies.cli_version("kyverno") >= k8s_policies.VALIDATING_SINCE:      # the type this CLI runs
        pols = _validating("Deny")
        for pol in pols:
            pol["spec"]["matchConstraints"]["namespaceSelector"] = selector
    else:
        pols = [_policy("Enforce")]
        for rule in pols[0]["spec"]["rules"]:
            for m in rule["match"]["any"]:
                m["resources"]["namespaceSelector"] = selector
    inv = {"kyverno_webhook": True, "kyverno_policies": pols,
           "namespaces": [{"name": "shop", "labels": {"env": "prod"}}, {"name": "sandbox", "labels": {"env": "dev"}}]}
    blocked, _ = admission.evaluate(inv)
    assert set(blocked) == {"shop"}  # rules that only select prod namespaces


def _gk(kind, **extra):
    return {"kind": kind, "name": kind.lower(), "enforcement_action": "deny",
            "match": {"kinds": [{"apiGroups": [""], "kinds": ["Pod"]}], "excludedNamespaces": ["kube-*"]},
            "parameters": {}, **extra}


def test_gatekeeper_constraints():
    from aisec.collectors.kubernetes import admission

    base = {"gatekeeper_webhook": True, "namespaces": [{"name": "shop", "labels": {}}, {"name": "kube-system", "labels": {}}],
            "gatekeeper_constraints": [_gk("K8sPSPPrivilegedContainer"), _gk("K8sPSPHostFilesystem"),
                                       _gk("K8sPSPHostNamespace")]}
    blocked, _ = admission.evaluate(base)
    assert set(blocked) == {"shop"} and blocked["shop"].startswith("Gatekeeper:")  # kube-* excluded
    dryrun = copy.deepcopy(base)
    dryrun["gatekeeper_constraints"][0]["enforcement_action"] = "dryrun"
    assert admission.evaluate(dryrun)[0] == {}
    rw_paths = copy.deepcopy(base)
    rw_paths["gatekeeper_constraints"][1]["parameters"] = {"allowedHostPaths": [{"pathPrefix": "/data", "readOnly": False}]}
    assert admission.evaluate(rw_paths)[0] == {}  # a writable hostPath is still allowed
    no_webhook = {**base, "gatekeeper_webhook": False}
    blocked, notes = admission.evaluate(no_webhook)
    assert blocked == {} and "no Gatekeeper validating webhook" in notes[0]


def test_network_policy_ingress_ports():
    from aisec.paths import netpol

    pod = {"namespace": "a", "name": "web", "labels": {"app": "web"}, "container_ports": {"http": 8080}}
    inv = {"network_policy_enforcer": "Calico", "network_policies": [{
        "namespace": "a", "name": "metrics-only", "pod_selector": {}, "policy_types": ["Ingress"],
        "ingress": [{"from": [{"ipBlock": {"cidr": "0.0.0.0/0"}}], "ports": [{"port": 9090}]}]}]}
    service = [{"port": 443, "target_port": 8080, "protocol": "TCP"}]
    assert netpol.ingress_from_outside(inv, pod, False, service) == (False, "a/metrics-only")
    assert netpol.ingress_from_outside(inv, pod, False, None)[0]  # unknown ports: upper bound
    inv["network_policies"][0]["ingress"][0]["ports"] = [{"port": "http"}]
    assert netpol.ingress_from_outside(inv, pod, False, service)[0]  # named port resolved through the pod
    assert netpol.ingress_from_outside(inv, pod, False, [{"port": 443, "target_port": "http", "protocol": "TCP"}])[0]


def test_recon_reads_gatekeeper_constraints():
    from aisec.collectors.kubernetes.recon import K8sRecon

    class Api(FakeApi):
        def get(self, url, params=None, timeout=None, verify=None, headers=None):
            if url.endswith("/apis/constraints.gatekeeper.sh/v1beta1"):
                return _Resp({"resources": [{"name": "k8spspprivilegedcontainer", "kind": "K8sPSPPrivilegedContainer"},
                                            {"name": "k8spspprivilegedcontainer/status"}]})
            if url.endswith("/k8spspprivilegedcontainer"):
                return _Resp({"items": [{"kind": "K8sPSPPrivilegedContainer", "metadata": {"name": "no-priv"},
                                         "spec": {"enforcementAction": "warn", "match": {"namespaces": ["shop"]}}}]})
            if url.endswith("validatingwebhookconfigurations"):
                return _Resp({"items": [{"metadata": {"name": "gatekeeper-validating-webhook-configuration"}}]})
            return super().get(url, params, timeout, verify, headers)

    inv = K8sRecon(api="http://127.0.0.1:8001", session=Api()).collect()
    assert inv["gatekeeper_webhook"] and inv["gatekeeper_constraints"] == [{
        "kind": "K8sPSPPrivilegedContainer", "name": "no-priv", "enforcement_action": "warn",
        "match": {"namespaces": ["shop"]}, "parameters": {}}]


def test_in_cluster_service_account(tmp_path, monkeypatch):
    from aisec.collectors.kubernetes.recon import K8sRecon, in_cluster_available

    sa = tmp_path / "sa"
    sa.mkdir()
    monkeypatch.delenv("KUBERNETES_SERVICE_HOST", raising=False)
    assert not in_cluster_available(sa)
    with pytest.raises(ValueError, match="not running in a Kubernetes pod"):
        K8sRecon(in_cluster=True, sa_dir=sa)
    (sa / "token").write_text("tok-123\n")
    (sa / "ca.crt").write_text("ca")
    monkeypatch.setenv("KUBERNETES_SERVICE_HOST", "10.96.0.1")
    monkeypatch.setenv("KUBERNETES_SERVICE_PORT", "443")
    monkeypatch.setenv("KUBECONFIG", str(tmp_path / "missing"))
    r = K8sRecon(sa_dir=sa)                      # no kubeconfig anywhere: the pod's service account
    assert r.server == "https://10.96.0.1:443" and r.verify == str(sa / "ca.crt")
    assert r.session.headers["Authorization"] == "Bearer tok-123"
    monkeypatch.setenv("KUBERNETES_SERVICE_HOST", "fd00::1")
    assert K8sRecon(in_cluster=True, sa_dir=sa).server == "https://[fd00::1]:443"
