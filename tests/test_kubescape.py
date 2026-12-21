"""Kubescape results (recorded from Kubescape 4.0.23, NSA framework, on aisec's Kubernetes lab)."""
import copy
import json

from conftest import FIXTURES

from aisec import ingest
from aisec import paths as attack_path
from aisec.core.models import Severity
from aisec.core.triage import TriageAgent
from aisec.ingest import kubescape

FIX = FIXTURES / "kubescape" / "nsa-lab.json"


def test_failed_controls_become_findings_per_resource():
    data = ingest.read_json_any(FIX)
    assert ingest.detect_format(data) == "kubescape"
    findings = ingest.parse(data)
    assert len(findings) == 79  # every failed (control, resource) pair of the report
    privileged = [f for f in findings if f.rule_id == "kubescape-C-0057"]
    assert [(f.resource, f.severity) for f in privileged] == [("k8s Pod shop/debug", Severity.HIGH)]
    admin = {f.resource for f in findings if f.rule_id == "kubescape-C-0035"}
    assert "k8s ServiceAccount ci/ci-bot" in admin
    assert all(f.cloud == "kubernetes" and f.references[0].startswith("https://hub.armosec.io/docs/c-")
               for f in findings)


def test_score_factor_severities_and_cap():
    assert [kubescape._severity(x) for x in (2, 5, 8, 10, None)] == [
        Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL, Severity.MEDIUM]
    data = json.loads(FIX.read_text())
    one = next(r for r in data["results"]
               if any(c["controlID"] == "C-0057" and c["status"]["status"] == "failed" for c in r["controls"]))
    data["results"] = [copy.deepcopy(one) for _ in range(kubescape.MAX_PER_CONTROL + 5)]
    assert len([f for f in kubescape.parse(data) if f.rule_id == "kubescape-C-0057"]) == kubescape.MAX_PER_CONTROL


def test_findings_on_an_attack_path_are_raised():
    k8s = json.loads((FIXTURES / "k8s-inventory.json").read_text())
    findings = attack_path.inventory_findings(k8s) + ingest.parse(ingest.read_json_any(FIX))
    attack_path.annotate(findings)
    debug = next(f for f in findings if f.rule_id == "kubescape-C-0057")
    assert "attack-path" in debug.tags  # the privileged debug pod is the node-escape step
    assert any("attack path" in r for r in TriageAgent().assess(debug).reasons)
