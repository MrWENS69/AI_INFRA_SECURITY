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


def test_the_demo_waits_for_the_emulator_the_guide_starts_in_the_background(monkeypatch):
    """The README starts moto on the line before, with `&`: the demo began before it listened."""
    import requests

    from aisec import demo

    answers = iter([requests.ConnectionError("refused"), requests.ConnectionError("refused"), "ready"])

    def get(url, timeout):
        answer = next(answers)
        if isinstance(answer, Exception):
            raise answer

    monkeypatch.setattr(demo.requests, "get", get)
    monkeypatch.setattr(demo.time, "sleep", lambda seconds: None)
    out = io.StringIO()
    demo._wait_for_the_emulator("http://127.0.0.1:15000", out)
    assert out.getvalue().count("waiting for the AWS emulator") == 1 and next(answers, "used up") == "used up"


def test_no_emulator_is_said_with_the_line_that_starts_it(monkeypatch, capsys):
    import requests

    from aisec import demo
    from aisec.core.targets import NothingThere

    def refuse(url, timeout):
        raise requests.ConnectionError("refused")

    monkeypatch.setattr(demo.requests, "get", refuse)
    with pytest.raises(NothingThere, match="moto_server -H 127.0.0.1 -p 15000"):
        demo._wait_for_the_emulator("http://127.0.0.1:15000", io.StringIO(), patience=0)


def test_an_installed_aisec_says_the_demo_needs_the_repository(monkeypatch, tmp_path, capsys):
    pytest.importorskip("boto3")
    from aisec import demo

    monkeypatch.setattr(demo, "SEED", tmp_path / "lab" / "aws" / "seed_moto.py")
    assert main(["demo", "aws"]) == 2
    said = capsys.readouterr().err
    assert "needs the files of the repository" in said and "Traceback" not in said


def test_an_approved_demo_without_custodian_stops_before_it_starts(monkeypatch, capsys):
    pytest.importorskip("boto3")
    from aisec import demo

    monkeypatch.setattr(demo.shutil, "which", lambda name: None)
    monkeypatch.setattr(demo, "_wait_for_the_emulator", lambda *a: pytest.fail("the lab was started"))
    assert main(["demo", "aws", "--approve"]) == 2
    assert demo.CUSTODIAN in capsys.readouterr().err


def test_the_install_line_of_custodian_is_the_one_of_the_guides():
    from pathlib import Path

    from aisec import demo

    docs = Path(__file__).resolve().parents[1] / "docs"
    assert all(demo.CUSTODIAN in (docs / name).read_text() for name in ("GETTING-STARTED.md", "FIRST-STEPS.md"))
