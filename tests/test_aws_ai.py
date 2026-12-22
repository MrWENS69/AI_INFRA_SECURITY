"""AWS AI services in recon-aws: SageMaker notebooks / models, Bedrock; notebook access as an escalation path."""
import json
import os
import subprocess

import pytest
from conftest import FIXTURES

from aisec import ingest
from aisec.ingest import aws_ai
from aisec.paths import build_graph

ROOT = FIXTURES.parents[1]


def _inventory(**extra):
    inv = json.loads((FIXTURES / "aws-inventory.json").read_text())
    inv["roles"].append({"name": "ml-notebook", "arn": "arn:aws:iam::123456789012:role/ml-notebook",
                         "trust": [{"Effect": "Allow", "Principal": {"Service": "sagemaker.amazonaws.com"},
                                    "Action": "sts:AssumeRole"}],
                         "statements": [{"Effect": "Allow", "Action": ["s3:GetObject"],
                                         "Resource": ["arn:aws:s3:::payment-records/*"]}]})
    inv["users"].append({"name": "data-scientist", "arn": "arn:aws:iam::123456789012:user/data-scientist",
                         "console": True, "mfa": False, "access_keys": [],
                         "statements": [{"Effect": "Allow", "Action": ["sagemaker:CreatePresignedNotebookInstanceUrl"],
                                         "Resource": ["*"]}]})
    inv["sagemaker_notebooks"] = [{"name": "research-nb", "role": "ml-notebook", "direct_internet": True,
                                   "root_access": True, "kms": False, "subnet": "",
                                   "arn": "arn:aws:sagemaker:eu-west-1:123456789012:notebook-instance/research-nb"}]
    inv["sagemaker_models"] = [{"name": "churn-model", "role": "ml-notebook", "network_isolation": False, "vpc": False,
                                "arn": "arn:aws:sagemaker:eu-west-1:123456789012:model/churn-model"}]
    inv["bedrock"] = {"invocation_logging": False, "guardrails": 0, "custom_models": 0}
    inv.update(extra)
    return inv


def test_opening_a_notebook_is_acting_as_its_role():
    g = build_graph(_inventory())
    edge = next(e for e in g.edges if e.src == "user:data-scientist" and e.dst == "role:ml-notebook")
    assert "CreatePresignedNotebookInstanceUrl" in edge.technique
    # the chain internet -> data-scientist (console, no MFA) -> ml-notebook exists; the cheapest path to a given bucket
    # may go elsewhere (wens reads every bucket in the lab)
    assert any(e.src == "internet" and e.dst == "user:data-scientist" for e in g.edges)
    assert not any(e.dst == "role:ml-notebook" and e.src != "user:data-scientist" for e in g.edges)


def test_posture_findings_and_bedrock_use():
    rules = {f.rule_id: f.severity.label for f in aws_ai.parse(_inventory())}
    assert rules == {"aws-sagemaker-notebook-internet": "medium", "aws-sagemaker-notebook-root": "medium",
                     "aws-sagemaker-notebook-no-kms": "low", "aws-sagemaker-model-no-isolation": "low"}  # Bedrock unused
    inv = _inventory()
    inv["roles"].append({"name": "support-agent", "arn": "arn:aws:iam::123456789012:role/support-agent", "statements": [],
                         "trust": [{"Effect": "Allow", "Principal": {"Service": "bedrock.amazonaws.com"},
                                    "Action": "sts:AssumeRole"}]})
    rules = {f.rule_id for f in aws_ai.parse(inv)}
    assert {"aws-bedrock-no-invocation-logging", "aws-bedrock-no-guardrails"} <= rules
    inv["bedrock"] = {"invocation_logging": None, "guardrails": None, "custom_models": None}   # not readable
    assert not {r for r in (f.rule_id for f in aws_ai.parse(inv)) if r.startswith("aws-bedrock")}
    # with a cluster in the same graph (EKS) the account's findings are still there; another cloud has none
    k8s = {"format": "aisec-inventory", "cloud": "kubernetes"}
    combined = {"format": "aisec-inventory", "cloud": "combined", "parts": [_inventory(), k8s]}
    assert {f.rule_id for f in aws_ai.parse(combined)} == set(rules_of(_inventory()))
    assert aws_ai.parse(k8s) == [] and aws_ai.parse({"format": "aisec-inventory", "cloud": "gcp", "roles": {}}) == []


def rules_of(inv):
    return [f.rule_id for f in aws_ai.parse(inv)]


def test_inventory_ingest_includes_ai_findings_and_proposals(tmp_path):
    from aisec.remediations.proposals import RemediationAgent

    path = tmp_path / "inv.json"
    path.write_text(json.dumps(_inventory()))
    findings = [f for f in ingest.load_file(path) if f.rule_id.startswith("aws-sagemaker")]
    assert len(findings) == 4
    assert {next(e for e in RemediationAgent().catalog if e.matches(f)).id for f in findings} == {"aws-ai-services"}


@pytest.mark.skipif(not os.getenv("AISEC_MOTO_ENDPOINT"), reason="set AISEC_MOTO_ENDPOINT to a running moto server")
def test_recon_reads_ai_services_on_moto(monkeypatch):
    pytest.importorskip("boto3")
    import requests

    from aisec.collectors.cloud.aws import AwsRecon

    endpoint = os.environ["AISEC_MOTO_ENDPOINT"]
    requests.post(f"{endpoint}/moto-api/reset", timeout=30).raise_for_status()
    subprocess.run(["uv", "run", "--no-project", "--with", "boto3", "python", "-I", str(ROOT / "lab/aws/seed_moto.py"),
                    endpoint], check=True, capture_output=True)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    inv = AwsRecon(region="eu-west-1", endpoint=endpoint).collect()
    assert [(n["name"], n["role"], n["direct_internet"], n["root_access"]) for n in inv["sagemaker_notebooks"]] == [
        ("research-nb", "ml-notebook", True, True)]
    assert inv["sagemaker_models"][0]["network_isolation"] is False
    assert inv["bedrock"]["invocation_logging"] is False and inv["bedrock"]["guardrails"] is None  # moto: no guardrails API
    rules = {f.rule_id for f in aws_ai.parse(inv)}
    assert {"aws-sagemaker-notebook-internet", "aws-sagemaker-notebook-root", "aws-bedrock-no-invocation-logging"} <= rules
    assert any(e.src == "user:data-scientist" and e.dst == "role:ml-notebook" for e in build_graph(inv).edges)
