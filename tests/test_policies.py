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
LEGACY = ROOT / "policies" / "kubernetes" / "legacy" / "high-priority-kyverno-clusterpolicy.yml"
TESTS = ROOT / "policies" / "kubernetes" / "tests"
CUSTODIAN_FILES = sorted((ROOT / "policies" / "custodian").glob("*.yml"))

kyverno = shutil.which("kyverno")
# the policies are ValidatingPolicy objects: a Kyverno CLI before 1.20 does not run them (the CI installs a current one)
current = bool(kyverno) and not k8s.runs(kyverno, POLICY)
custodian = shutil.which("custodian")


def test_all_policy_files_are_valid_yaml():
    for path in [POLICY, LEGACY, *CUSTODIAN_FILES]:
        assert list(yaml.safe_load_all(path.read_text()))


def test_committed_kyverno_suite_is_up_to_date(tmp_path):
    k8s.write_tests(tmp_path)
    for name in ("resources.yaml", "kyverno-test.yaml"):
        assert (tmp_path / name).read_text() == (TESTS / name).read_text(), f"run: uv run aisec fuzz k8s --write-tests {TESTS}"


def test_every_k8s_mutation_targets_an_existing_control():
    controls = [d["metadata"]["name"] for d in yaml.safe_load_all(POLICY.read_text())]
    assert {rule for _, rule in k8s.MUTATIONS.values()} <= set(controls) and len(controls) == len(set(controls)) == 10


def test_the_policies_are_the_type_kyverno_runs_and_the_frozen_form_has_the_same_controls():
    docs = list(yaml.safe_load_all(POLICY.read_text()))
    # Kyverno 1.20 no longer runs kyverno.io/v1 ClusterPolicy: every control is a ValidatingPolicy on pods, in
    # Audit as shipped, evaluated in the background too, and generated for the controllers that make pods
    for d in docs:
        spec = d["spec"]
        assert (d["apiVersion"], d["kind"]) == ("policies.kyverno.io/v1", "ValidatingPolicy"), d["metadata"]["name"]
        assert spec["validationActions"] == ["Audit"] and spec["evaluation"]["background"]["enabled"] is True
        assert spec["matchConstraints"]["resourceRules"] == [{"apiGroups": [""], "apiVersions": ["v1"],
                                                               "operations": ["CREATE", "UPDATE"], "resources": ["pods"]}]
        assert {"deployments", "statefulsets", "daemonsets", "jobs", "cronjobs"} <= set(spec["autogen"]["podControllers"]["controllers"])
        assert len(spec["validations"]) == 1 and spec["validations"][0]["message"]
    # the controls that read containers read the three lists
    for d in docs:
        text = yaml.safe_dump(d)
        if "variables.containers" in text:
            assert all(part in text for part in ("object.spec.containers", "initContainers", "ephemeralContainers")), d["metadata"]["name"]
    # the form for Kyverno 1.19 and older: one ClusterPolicy whose rules have the same names and messages
    legacy = yaml.safe_load(LEGACY.read_text())
    assert (legacy["apiVersion"], legacy["kind"]) == ("kyverno.io/v1", "ClusterPolicy")
    assert [r["name"] for r in legacy["spec"]["rules"]] == [d["metadata"]["name"] for d in docs]
    assert [" ".join(r["validate"]["message"].split()) for r in legacy["spec"]["rules"]] == [
        " ".join(d["spec"]["validations"][0]["message"].split()) for d in docs]


def test_a_cli_that_does_not_run_a_policy_type_says_so_instead_of_answering(tmp_path, monkeypatch):
    legacy_kinds, current_kinds = k8s.kinds(LEGACY), k8s.kinds(POLICY)
    assert legacy_kinds == {"ClusterPolicy"} and current_kinds == {"ValidatingPolicy"}
    for version, policy, expected in (((1, 15), POLICY, "does not run ValidatingPolicy"), ((1, 19), POLICY, "does not run ValidatingPolicy"),
                                      ((1, 20), POLICY, ""), ((1, 24), POLICY, ""), ((1, 15), LEGACY, ""),
                                      ((1, 20), LEGACY, "no longer runs kyverno.io ClusterPolicy"), ((), POLICY, "")):
        monkeypatch.setattr(k8s, "cli_version", lambda kyverno, v=version: v)
        assert expected in k8s.runs("kyverno", policy) and bool(k8s.runs("kyverno", policy)) == bool(expected), (version, policy.name)
    # the fuzzer refuses to answer with such a CLI: its answer would read as "31 gaps"
    monkeypatch.setattr(k8s, "cli_version", lambda kyverno: (1, 15))
    with pytest.raises(RuntimeError, match="does not run ValidatingPolicy"):
        k8s.fuzz_policy(POLICY, "kyverno")


def test_a_result_names_its_control_for_both_policy_types():
    # what `kyverno apply --policy-report` says: a rule of a ClusterPolicy, or a ValidatingPolicy as a whole
    assert k8s.control({"policy": "high-priority-security", "rule": "disallow-privileged", "result": "fail"}) == "disallow-privileged"
    assert k8s.control({"policy": "disallow-privileged", "rule": "validation", "source": "KyvernoValidatingPolicy",
                        "result": "fail"}) == "disallow-privileged"
    # the generated suite: the safe pod passes every control, each variant fails its own, pods and deployments alike
    suite = yaml.safe_load((TESTS / "kyverno-test.yaml").read_text())
    assert all(r["isValidatingPolicy"] is True and "rule" not in r for r in suite["results"])
    passing = [r for r in suite["results"] if r["result"] == "pass"]
    assert len(passing) == 10 and all(r["resources"] == ["fz-safe"] for r in passing)
    failing = [r for r in suite["results"] if r["result"] == "fail"]
    assert len(failing) == len(k8s.variants()) and {r["kind"] for r in failing} == {"Pod", "Deployment"}
    assert not any(r["policy"].startswith("autogen-") for r in suite["results"])


@pytest.mark.skipif(not current, reason="no Kyverno CLI of 1.20 or later installed")
def test_kyverno_suite_passes():
    proc = subprocess.run([kyverno, "test", str(TESTS)], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stdout[-2000:]


@pytest.mark.skipif(not current, reason="no Kyverno CLI of 1.20 or later installed")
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
