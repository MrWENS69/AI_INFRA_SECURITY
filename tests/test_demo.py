"""aisec demo aws / eks: the whole loop on the local labs."""
import io
import os
import shutil

import pytest

from aisec.cli import main

MOTO = os.getenv("AISEC_MOTO_ENDPOINT")


def test_demo_refuses_anything_but_a_local_moto():
    pytest.importorskip("boto3")
    from aisec.demo import run

    with pytest.raises(SystemExit, match="local moto"):
        run("https://s3.amazonaws.com", out=io.StringIO())


@pytest.mark.skipif(not MOTO, reason="set AISEC_MOTO_ENDPOINT to a running moto server")
def test_demo_without_approval_proposes_and_stops(tmp_path):
    pytest.importorskip("boto3")
    from aisec.demo import run

    out = io.StringIO()
    result = run(MOTO, approve=False, out=out, workdir=tmp_path)
    text = out.getvalue()
    assert result["admin_cost_before"] == 2 and result["paths_before"] >= 3
    assert "Fixes that help most" in text and "break-path-ec2-" in text
    assert "Not applied: destructive changes need a human decision" in text
    assert "status" not in result


@pytest.mark.skipif(not (MOTO and shutil.which("custodian")), reason="needs moto and Cloud Custodian")
def test_demo_with_approval_breaks_the_ssrf_step(tmp_path, capsys):
    assert main(["demo", "aws", "--endpoint", MOTO, "--approve"]) == 0
    text = capsys.readouterr().out
    assert "applied-verified" in text and "(cost 2 -> 4)" in text


K8S = os.getenv("AISEC_K8S_KUBECONFIG")


def test_eks_demo_refuses_a_remote_cluster(tmp_path):
    pytest.importorskip("boto3")
    from aisec.demo import run_eks

    cfg = tmp_path / "kubeconfig"
    cfg.write_text("""
apiVersion: v1
clusters: [{name: c, cluster: {server: "https://prod.example.com:6443"}}]
users: [{name: u, user: {token: abc}}]
contexts: [{name: c, context: {cluster: c, user: u}}]
current-context: c
""")
    with pytest.raises(SystemExit, match="local lab API server"):
        run_eks("http://127.0.0.1:15000", str(cfg), out=io.StringIO())


@pytest.mark.skipif(not (MOTO and K8S), reason="needs moto and the Kubernetes lab (AISEC_K8S_KUBECONFIG)")
def test_eks_demo_closes_the_cluster_entry_and_restores_the_lab(tmp_path):
    pytest.importorskip("boto3")
    from aisec.collectors.kubernetes.recon import K8sRecon
    from aisec.demo import run_eks

    out = io.StringIO()
    proposed = run_eks(MOTO, K8S, approve=False, out=out, workdir=tmp_path / "a")
    assert proposed["cross_path"] == "secret ci/registry-credentials" and "[Kubernetes -> AWS]" in out.getvalue()
    assert "Not applied" in out.getvalue() and "status" not in proposed
    done = run_eks(MOTO, K8S, approve=True, out=io.StringIO(), workdir=tmp_path / "b")
    assert done["status"] == "applied-verified" and done["cost_after"] > done["cost_before"]
    recon = K8sRecon(kubeconfig=K8S)
    svc = recon.session.get(f"{recon.server}/api/v1/namespaces/ci/services/builder-ui", verify=recon.verify).json()
    assert svc["spec"]["type"] == "NodePort"  # lab restored for the next run
