"""Policy-as-code checks. Kyverno / Custodian tests are skipped when the CLI is not installed
(CI installs both: see .github/workflows/security-pipeline.yml)."""
import shutil
import subprocess
from string import Template

import pytest
import yaml
from conftest import ROOT

from aisec.collectors.kubernetes import policies as k8s
from aisec.remediations.proposals import load_catalog

POLICY = ROOT / "policies" / "kubernetes" / "high-priority-kyverno.yml"
TESTS = ROOT / "policies" / "kubernetes" / "tests"
CUSTODIAN_FILES = sorted((ROOT / "policies" / "custodian").glob("*.yml"))

kyverno = shutil.which("kyverno")
custodian = shutil.which("custodian")


def test_all_policy_files_are_valid_yaml():
    for path in [POLICY, *CUSTODIAN_FILES]:
        assert list(yaml.safe_load_all(path.read_text()))


def test_committed_kyverno_suite_is_up_to_date(tmp_path):
    k8s.write_tests(tmp_path)
    for name in ("resources.yaml", "kyverno-test.yaml"):
        assert (tmp_path / name).read_text() == (TESTS / name).read_text(), f"run: uv run aisec fuzz k8s --write-tests {TESTS}"


def test_every_k8s_mutation_targets_an_existing_rule():
    rules = {r["name"] for r in yaml.safe_load(POLICY.read_text())["spec"]["rules"]}
    assert {rule for _, rule in k8s.MUTATIONS.values()} <= rules


@pytest.mark.skipif(not kyverno, reason="kyverno CLI not installed")
def test_kyverno_suite_passes():
    proc = subprocess.run([kyverno, "test", str(TESTS)], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stdout[-2000:]


@pytest.mark.skipif(not kyverno, reason="kyverno CLI not installed")
def test_policy_fuzzer_finds_no_gap():
    findings, stats = k8s.fuzz_policy(POLICY, kyverno)
    assert stats["gaps"] == [] and stats["safe_pod_rejected_by"] == []


def _catalog_policies() -> str:
    values = dict(resource="arn:aws:ec2:eu-west-1:1:instance/i-1", resource_id="i-1", slug="test", rule_id="r",
                  title="t", location="l", fixed="", fixed_text="", fixed_step="")
    docs = []
    for entry in load_catalog():
        if entry.policy_kind == "custodian" and entry.policy:
            docs.extend(yaml.safe_load(Template(entry.policy).substitute(values))["policies"])
    names = [p["name"] for p in docs]
    assert len(names) == len(set(names)), "policy names must be unique"
    return yaml.safe_dump({"policies": docs})


@pytest.mark.skipif(not custodian, reason="custodian not installed")
@pytest.mark.parametrize("path", CUSTODIAN_FILES, ids=lambda p: p.name)
def test_custodian_policy_files_validate(path):
    proc = subprocess.run([custodian, "validate", str(path)], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr[-2000:]


@pytest.mark.skipif(not custodian, reason="custodian not installed")
def test_catalog_custodian_policies_validate(tmp_path):
    f = tmp_path / "catalog.yml"
    f.write_text(_catalog_policies())
    proc = subprocess.run([custodian, "validate", str(f)], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr[-2000:]
