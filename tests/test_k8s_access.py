"""An API server whose identity is not checked (kubeconfig insecure-skip-tls-verify, or http): recorded by the
collector, and a finding (aisec.ingest.k8s_access)."""
import base64
import json

from test_k8s_paths import FakeApi

from aisec import ingest
from aisec.collectors.kubernetes.recon import K8sRecon
from aisec.core.models import Severity
from aisec.ingest import k8s_access
from aisec.remediations.proposals import RemediationAgent

PEM = base64.b64encode(b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n").decode()


def _recon(tmp_path, cluster: str, user: str) -> K8sRecon:
    cfg = tmp_path / "kubeconfig"
    cfg.write_text(f"""
apiVersion: v1
clusters: [{{name: lab-cluster, cluster: {cluster}}}]
users: [{{name: u, user: {user}}}]
contexts: [{{name: lab, context: {{cluster: lab-cluster, user: u}}}}]
current-context: lab
""")
    return K8sRecon(kubeconfig=str(cfg), session=FakeApi())


def test_a_token_sent_to_an_unverified_api_server_is_a_high_finding(tmp_path):
    recon = _recon(tmp_path, '{server: "https://k8s.example.com:6443", insecure-skip-tls-verify: true}', "{token: abc}")
    assert recon.verify is False        # what kubectl does with that kubeconfig: unchanged
    inv = recon.collect()
    assert inv["api_not_verified"] == {"why": "insecure-skip-tls-verify: true for the cluster lab-cluster in the kubeconfig", "token": True}
    (finding,) = k8s_access.parse(inv)
    assert (finding.source, finding.rule_id, finding.severity) == ("recon-k8s", "k8s-api-certificate-not-verified", Severity.HIGH)
    assert finding.title == "The identity of the Kubernetes API server is not checked: its bearer token goes to whoever answers"
    assert finding.description.startswith("Insecure-skip-tls-verify: true for the cluster lab-cluster in the kubeconfig. ")
    assert "certificate-authority-data" in finding.remediation and finding.location == "k8s.example.com:6443"
    assert "abc" not in json.dumps(finding.to_dict())           # never the token
    # the inventory format runs the check, and the catalog has the fix: a process, nothing applied
    (tmp_path / "inv.json").write_text(json.dumps(inv))
    assert [f.rule_id for f in ingest.load_file(tmp_path / "inv.json")].count("k8s-api-certificate-not-verified") == 1
    proposal = RemediationAgent().propose(finding)
    assert proposal.policy_kind == "process" and not proposal.destructive and "k8s-api-certificate-not-verified" in proposal.title
    # in a combined inventory too
    assert [f.rule_id for f in k8s_access.parse({"cloud": "combined", "parts": [{"cloud": "aws"}, inv]})] == ["k8s-api-certificate-not-verified"]


def test_a_client_certificate_is_not_disclosed_and_the_answers_can_still_be_forged(tmp_path):
    recon = _recon(tmp_path, '{server: "https://k8s.example.com:6443", insecure-skip-tls-verify: true}',
                   f"{{client-certificate-data: {PEM}, client-key-data: {PEM}}}")
    (finding,) = k8s_access.parse(recon.collect())
    assert finding.severity == Severity.MEDIUM and finding.title == "The identity of the Kubernetes API server is not checked"
    assert "whose key is not disclosed" in finding.description and "can still be forged" in finding.description


def test_a_token_over_http_is_said_and_a_verified_server_is_not_a_finding(tmp_path):
    clear = _recon(tmp_path, '{server: "http://k8s.example.com:8080"}', "{token: abc}").collect()
    assert clear["api_not_verified"] == {"why": "the server of the cluster lab-cluster in the kubeconfig is reached over http", "token": True}
    assert k8s_access.parse(clear)[0].severity == Severity.HIGH
    # nothing is sent in clear: nothing to say
    assert "api_not_verified" not in _recon(tmp_path, '{server: "http://k8s.example.com:8080"}', "{}").collect()
    # the CA of the cluster in the kubeconfig, or the system's trust: verified
    for cluster in (f'{{server: "https://k8s.example.com:6443", certificate-authority-data: {PEM}}}', '{server: "https://k8s.example.com:6443"}'):
        recon = _recon(tmp_path, cluster, "{token: abc}")
        inv = recon.collect()
        assert recon.verify is not False and "api_not_verified" not in inv and k8s_access.parse(inv) == []
    # a local proxy given with --api sends no credential of its own
    assert "api_not_verified" not in K8sRecon(api="http://127.0.0.1:8001", session=FakeApi()).collect()
    assert k8s_access.parse({"cloud": "aws"}) == [] and k8s_access.parse({}) == []


def test_the_pod_service_account_verifies_with_the_cluster_ca(tmp_path, monkeypatch):
    sa = tmp_path / "sa"
    sa.mkdir()
    (sa / "token").write_text("abc")
    (sa / "ca.crt").write_text("ca")
    monkeypatch.setenv("KUBERNETES_SERVICE_HOST", "192.0.2.1")
    recon = K8sRecon(in_cluster=True, sa_dir=sa, session=FakeApi())
    assert recon.verify == str(sa / "ca.crt") and "api_not_verified" not in recon.collect()
