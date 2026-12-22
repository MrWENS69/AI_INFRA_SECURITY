"""aisec paths --validate: attack paths replayed step by step on the labs (lab endpoints only)."""
import copy
import json
import os
from pathlib import Path

import pytest

from aisec.cli import main
from aisec.core.scope import ScopeError
from aisec.paths import inventory_findings
from aisec.redteam import validate as v

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests/fixtures/aws-inventory.json"
WEB_PATH = ["internet", "instance:i-7ffbb39f038fa004a", "role:ci-deployer", "admin"]


class FakeLab:
    """A lab whose live configuration is a given inventory; probes confirm one move."""

    def __init__(self, inv, probe_ok=True):
        self.inv, self.probe_ok = inv, probe_ok

    def inventory(self):
        return copy.deepcopy(self.inv)

    def probe(self, src, dst, technique):
        if technique.startswith("instance credentials via IMDSv1"):
            return (v.CONFIRMED, "credentials issued") if self.probe_ok else (v.REFUTED, "IMDSv2 required")
        return None


@pytest.fixture()
def inv():
    return json.loads(FIXTURE.read_text())


def test_refuses_anything_but_a_lab_endpoint():
    with pytest.raises(ScopeError, match="not a lab endpoint"):
        v.AwsLab("https://ec2.eu-west-1.amazonaws.com")
    with pytest.raises(ScopeError):
        v.AwsLab("http://198.51.100.7:15000")
    with pytest.raises(ScopeError):
        v.K8sLab(api="https://203.0.113.10:6443")
    assert main(["paths", str(FIXTURE), "--validate", "--endpoint", "http://198.51.100.7:15000"]) == 2
    assert main(["paths", str(FIXTURE), "--validate"]) == 2  # no lab given


def test_a_path_that_holds_and_is_exercised(inv):
    results, fresh = v.validate(inv, aws=FakeLab(inv))
    admin = next(r for r in results if r.target == "admin")
    assert admin.nodes == WEB_PATH and admin.validated and admin.dynamic and admin.exercised == 1
    assert [s.status for s in admin.steps] == [v.CONFIG, v.CONFIRMED, v.CONFIG]
    assert fresh["validation"][" -> ".join(WEB_PATH)]["dynamic"] is True
    finding = next(f for f in inventory_findings(fresh) if f.rule_id == "path-to-admin")
    assert finding.validated and finding.raw["validation"]["exercised"] == 1  # +20 in triage
    logs = next(r for r in results if r.target == "bucket:internal-logs")
    assert logs.validated and not logs.dynamic  # nothing exercised: holds on the configuration only
    assert not next(f for f in inventory_findings(fresh) if f.rule_id == "path-to-bucket").validated


def test_a_fixed_step_breaks_the_path(inv):
    fixed = copy.deepcopy(inv)
    next(i for i in fixed["instances"] if i["name"] == "web")["imds_v1"] = False  # the approved fix: IMDSv2
    results, _ = v.validate(inv, aws=FakeLab(fixed))
    admin = next(r for r in results if r.target == "admin")
    assert not admin.validated and admin.failed_at == 1 and admin.steps[-1].status == v.REFUTED
    assert "no longer in the live configuration" in admin.steps[-1].evidence
    assert admin.other_route_cost == 4  # admin is still reachable through IMDSv2 (code execution on the host)
    # a probe can refute a step the configuration still shows
    results, _ = v.validate(inv, aws=FakeLab(inv, probe_ok=False))
    assert next(r for r in results if r.target == "admin").failed_at == 1


def test_inventory_kind_needs_the_matching_lab(inv):
    with pytest.raises(ValueError, match="--endpoint"):
        v.validate(inv)
    with pytest.raises(ValueError, match="--kubeconfig"):
        v.validate({**inv, "cloud": "kubernetes"}, aws=FakeLab(inv))


@pytest.mark.skipif(not os.getenv("AISEC_MOTO_ENDPOINT"), reason="set AISEC_MOTO_ENDPOINT to a running moto server")
def test_moto_lab_before_and_after_the_imdsv2_fix(tmp_path, capsys):
    import runpy

    import requests

    from aisec.collectors.cloud.aws import AwsRecon

    endpoint = os.environ["AISEC_MOTO_ENDPOINT"]
    requests.post(f"{endpoint}/moto-api/reset", timeout=30).raise_for_status()
    runpy.run_path(str(ROOT / "lab/aws/seed_moto.py"))["main"](endpoint)
    lab = v.AwsLab(endpoint)
    inv = AwsRecon(region="eu-west-1", endpoint=endpoint, session=lab.session).collect()
    results, _ = v.validate(inv, aws=lab)
    admin = next(r for r in results if r.target == "admin")
    assert admin.dynamic and admin.steps[1].status == v.CONFIRMED and "STS issued" in admin.steps[1].evidence
    assert all(r.dynamic for r in results)
    web = next(i for i in inv["instances"] if i["name"] == "web")["id"]
    lab.client("ec2").modify_instance_metadata_options(InstanceId=web, HttpTokens="required")
    try:
        again = next(r for r in v.validate(inv, aws=lab)[0] if r.target == "admin")
        assert not again.validated and again.failed_at == 1
        out = tmp_path / "validated.json"
        assert main(["paths", _write(tmp_path, inv), "--validate", "--endpoint", endpoint, "--out", str(out)]) == 0
        assert "broken at step 2" in capsys.readouterr().out and json.loads(out.read_text())["validation"]
    finally:
        lab.client("ec2").modify_instance_metadata_options(InstanceId=web, HttpTokens="optional")


def _write(tmp_path, inv):
    path = tmp_path / "inv.json"
    path.write_text(json.dumps(inv))
    return str(path)


@pytest.mark.skipif(not os.getenv("AISEC_K8S_KUBECONFIG"), reason="set AISEC_K8S_KUBECONFIG to the lab API server")
def test_kubernetes_lab_rbac_and_admission_probes():
    lab = v.K8sLab(kubeconfig=os.environ["AISEC_K8S_KUBECONFIG"])
    results, _ = v.validate(lab.inventory(), k8s=lab)
    admin = next(r for r in results if r.target == "admin")
    assert admin.dynamic and "SubjectAccessReview" in admin.steps[-1].evidence
    assert lab.can("ci/ci-bot", "*", "*", group="*") and not lab.can("shop/storefront", "list", "nodes")
    admitted, why = lab.dry_run_escape_pod("ci/ci-bot", "jobs")  # Pod Security "baseline" enforced in jobs
    assert not admitted and "PodSecurity" in why
    admitted, why = lab.dry_run_escape_pod("ci/ci-bot", "shop")
    assert admitted and "dry run" in why


def test_the_dry_run_is_made_with_the_groups_a_service_account_has():
    """#312: a group header replaces the groups the API server gives an impersonated service account by itself
    (its two service-account groups, and system:authenticated). None is sent."""
    lab = v.K8sLab(api="http://127.0.0.1:8001")
    sent = {}

    class Resp:
        status_code, headers, text = 403, {"content-type": "application/json"}, ""

        def json(self):
            return {"message": 'pods "x" is forbidden: violates PodSecurity "baseline:latest": privileged'}

    def post(url, json=None, timeout=None, verify=None, headers=None):
        sent.update(url=url, headers=headers, pod=json)
        return Resp()

    lab.recon.session.post = post
    admitted, why = lab.dry_run_escape_pod("ci/ci-bot", "jobs")
    assert not admitted and "PodSecurity" in why
    assert sent["url"] == "http://127.0.0.1:8001/api/v1/namespaces/jobs/pods?dryRun=All"      # nothing is created
    assert sent["headers"] == {"Impersonate-User": "system:serviceaccount:ci:ci-bot"}
    assert not any(h.lower() == "impersonate-group" for h in sent["headers"])
