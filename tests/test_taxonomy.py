"""OWASP LLM / OWASP agentic / MITRE ATLAS ids on AI findings (aisec.core.taxonomy)."""
import pickle
from pathlib import Path

import pytest
import yaml
from conftest import FIXTURES

from aisec import ingest
from aisec.core import taxonomy
from aisec.core.drift import DriftReport
from aisec.core.models import Assessment, Finding, Severity
from aisec.exports.ocsf import to_event
from aisec.exports.report import ReportingAgent, html_report
from aisec.exports.sarif import to_sarif

ROOT = Path(__file__).resolve().parents[1]

# every AI rule id the parsers emit; a new one must be added here and mapped in aisec/core/taxonomy.py
AI_RULES = """
agent-auto-approve-all agent-mcp-auto-approved agent-never-asks agent-no-sandbox agent-permissions-bypassed
agent-project-servers-auto-enabled agent-shell-auto-approved agent-tool-auto-approved
agent-fw-code-execution-unsandboxed agent-fw-shell-tool agent-fw-dangerous-flag agent-fw-no-human-approval
agent-fw-unbounded-loop agent-fw-remote-prompt-unpinned
agent-config-changed agent-config-new agent-config-removed agent-config-hidden-text
mcp-auto-approved-tools mcp-broad-filesystem mcp-container-escape mcp-credentials-exposed mcp-inline-secret
mcp-remote-plaintext mcp-tool-changed mcp-tool-command-execution mcp-tool-exfiltration mcp-tool-flagged
mcp-tool-invisible-text mcp-tool-new mcp-tool-poisoning mcp-tool-sensitive-file mcp-tool-shadowing
mcp-unpinned-image mcp-unpinned-package
cisco-mcp-prompt-injection cisco-mcp-tool-poisoning cisco-mcp-data-exfiltration cisco-mcp-credential-harvesting
mcp-gateway-call-blocked mcp-gateway-call-confirmed mcp-gateway-call-declined mcp-gateway-call-needs-confirmation
mcp-gateway-call-rate-limited mcp-gateway-call-secret mcp-gateway-result-flagged mcp-gateway-tool-changed
mcp-gateway-tool-withheld
llm-prompt-injection llm-indirect-prompt-injection llm-secret-in-prompt:openai llm-secret-in-answer:aws
llm-high-impact-tool llm-high-impact-tool-after-injection llm-unusual-volume
ci-agent-pwn-request ci-agent-untrusted-trigger ci-template-injection
doc-bidi-controls doc-hidden-injection doc-invisible-text doc-visible-injection
model-dangerous-import model-decode-incomplete model-malformed model-unknown-import
web-agent-card-no-auth web-mcp-exposed web-model-api-exposed web-ollama-exposed
k8s-ai-code-exec-exposed k8s-ai-code-exec-unisolated k8s-ai-gpu-exposed k8s-ai-model-registry-exposed
k8s-ai-model-registry-unisolated k8s-ai-model-server-exposed k8s-ai-vector-db-exposed container-ai-exposed
aws-bedrock-no-guardrails aws-bedrock-no-invocation-logging aws-sagemaker-model-no-isolation
aws-sagemaker-notebook-internet aws-sagemaker-notebook-no-kms aws-sagemaker-notebook-root
aws-bedrock-access-probed aws-bedrock-invocation-denied aws-bedrock-model-access-enabled
aws-bedrock-invocation-logging-deleted aws-bedrock-new-identity aws-bedrock-new-region aws-bedrock-usage-jump
aws-bedrock-guardrail-removed aws-bedrock-guardrail-changed aws-bedrock-guardrail-intervened
dns-ai-provider-new dns-ai-model-hub-new flow-ai-service-reached-from-internet
azure-ai-keys-listed azure-ai-key-regenerated azure-ai-deployment-created azure-ai-content-filter-changed
azure-ai-content-filter-removed azure-ai-logging-removed azure-ai-new-identity
""".split()
# informational rules: not a risk on their own, so no taxonomy
NOT_A_RISK = {"mcp-gateway-tool-pinned", "mcp-config-unreadable", "ci-workflow-unreadable",
              "bedrock-invocation-log-no-content", "dns-ai-provider-queried"}


def _finding(rule, tags=(), source="test"):
    return Finding(source=source, rule_id=rule, title=rule, severity=Severity.HIGH, resource="r", tags=list(tags))


def test_every_id_in_the_table_exists():
    for _, llm, asi, atlas in taxonomy.RULES:
        assert set(llm) <= set(taxonomy.OWASP_LLM) and set(asi) <= set(taxonomy.OWASP_AGENTIC)
        assert set(atlas) <= set(taxonomy.ATLAS)
    for llm, (asi, atlas) in taxonomy.BY_LLM.items():
        assert llm in taxonomy.OWASP_LLM and set(asi) <= set(taxonomy.OWASP_AGENTIC) and set(atlas) <= set(taxonomy.ATLAS)
    assert set(taxonomy.BY_LLM) == set(taxonomy.OWASP_LLM)


@pytest.mark.parametrize("rule", AI_RULES)
def test_every_ai_rule_is_mapped(rule):
    assert taxonomy.is_ai(rule)
    llm, asi, atlas = taxonomy.lookup(rule)
    assert llm, f"{rule}: no OWASP LLM id"


def test_every_semgrep_ai_rule_is_mapped():
    for name in ("llm-rules.yml", "mcp-rules.yml"):
        for rule in yaml.safe_load((ROOT / ".semgrep" / name).read_text())["rules"]:
            # Semgrep prefixes the id with the config path when it runs a rule file
            for rule_id in (rule["id"], f"semgrep.{name[:-4]}.{rule['id']}"):
                assert taxonomy.lookup(rule_id), rule_id


def test_informational_rules_get_no_taxonomy():
    for rule in NOT_A_RISK:
        assert taxonomy.lookup(rule) is None and taxonomy.tags(_finding(rule)) == []
    assert taxonomy.tags(_finding("web-missing-hsts")) == [] and not taxonomy.is_ai("web-missing-hsts")


def test_findings_from_the_ai_scanners_are_tagged(tmp_path):
    from aisec.ai import mcp_scan, scan_docs, scan_model, scan_workflows

    (tmp_path / "evil.pkl").write_bytes(pickle.dumps(_Evil()))
    mcp = FIXTURES / "mcp"
    inventories = [mcp_scan.build_inventory([mcp / "project", mcp / "agents", mcp / "claude.json"]),
                   scan_workflows.scan([FIXTURES / "workflows" / "vulnerable"]),
                   scan_docs.scan([FIXTURES / "docs" / "poisoned"]), scan_model.scan([tmp_path])]
    seen = set()
    for inv in inventories:
        for f in ingest.parse(inv):
            if taxonomy.is_ai(f.rule_id) and f.rule_id not in NOT_A_RISK:
                assert any(t.startswith("owasp-llm") for t in f.tags), f.rule_id
                seen.add(f.rule_id.split("-")[0])
    assert {"mcp", "agent", "ci", "doc", "model"} <= seen


class _Evil:
    def __reduce__(self):
        import os
        return os.system, ("true",)  # never unpickled: the scan decodes, it does not load


def test_red_team_results_are_mapped_from_their_owasp_tag():
    direct = _finding("instruction-override", ["LLM01:2025 Prompt Injection"], "promptfoo")
    indirect = _finding("instruction-override:indirect", ["LLM01:2025 Prompt Injection"], "promptfoo")
    assert taxonomy.tags(direct) == ["owasp-llm01", "owasp-asi01", "atlas-aml.t0051.000"]
    assert taxonomy.tags(indirect) == ["owasp-llm01", "owasp-asi01", "atlas-aml.t0051.001"]
    assert taxonomy.labels(indirect) == ["LLM01 Prompt Injection", "ASI01 Agent Goal Hijack",
                                         "AML.T0051.001 LLM Prompt Injection: Indirect"]
    assert taxonomy.tags(_finding("unbounded-consumption", ["LLM10:2025 Unbounded Consumption"])) == [
        "owasp-llm10", "owasp-asi08", "atlas-aml.t0029", "atlas-aml.t0034"]


def test_annotate_is_idempotent_and_coverage_counts_findings():
    findings = [_finding("mcp-tool-poisoning"), _finding("llm-indirect-prompt-injection"), _finding("web-missing-hsts")]
    taxonomy.annotate(findings)
    taxonomy.annotate(findings)
    assert findings[0].tags == sorted(set(findings[0].tags)) and findings[2].tags == []
    cov = taxonomy.coverage(findings)
    assert cov["OWASP LLM"] == {"LLM01 Prompt Injection": 2}
    assert cov["MITRE ATLAS"]["AML.T0051.001 LLM Prompt Injection: Indirect"] == 2
    assert list(cov) == ["OWASP LLM", "OWASP Agentic", "MITRE ATLAS"]


def test_report_sarif_and_ocsf_carry_the_ids():
    f = _finding("mcp-tool-poisoning")
    taxonomy.annotate([f])
    ranked = [(f, Assessment(f.fingerprint, 80, "P1", ["test"]))]
    drift = DriftReport(new=set(), resolved=set(), persisting=set(), previous_run=None)
    agent = ReportingAgent()
    md = agent.markdown(ranked, drift, [])
    assert "## AI risks" in md and "| ASI04 Agentic Supply Chain Vulnerabilities | 1 |" in md
    assert "- **AI risk:** LLM01 Prompt Injection, ASI01 Agent Goal Hijack" in md
    assert agent.summary(ranked, drift, [])["ai_taxonomy"]["OWASP LLM"] == {"LLM01 Prompt Injection": 1}
    assert "<h2>AI risks</h2>" in html_report(agent, ranked, drift, [])
    sarif_tags = to_sarif([f.to_dict()], include_all=True)["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["tags"]
    assert sarif_tags[0] == "security" and "owasp-llm01" in sarif_tags and "atlas-aml.t0110.000" in sarif_tags
    types = to_event(f.to_dict(), 0)["finding_info"]["types"]
    assert "OWASP-LLM01" in types and "OWASP-ASI04" in types and "MITRE-ATLAS-AML.T0051.001" in types


def test_sarif_keeps_taxonomy_tags_under_the_cap():
    f = _finding("mcp-tool-poisoning", [f"extra-{i}" for i in range(12)])
    taxonomy.annotate([f])
    tags = to_sarif([f.to_dict()], include_all=True)["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["tags"]
    assert len(tags) == 9 and {"owasp-llm01", "owasp-asi01", "owasp-asi04", "atlas-aml.t0051.001"} <= set(tags)


@pytest.mark.parametrize("rule, atlas", [
    ("hub-dataset-revision-unpinned", "AML.T0010.002"), ("mcp-unpinned-image", "AML.T0010.004"),
    ("model-dangerous-import", "AML.T0112.001"), ("model-keras-lambda", "AML.T0112.001"),
    ("agent-shell-auto-approved", "AML.T0112.000"), ("agent-permissions-bypassed", "AML.T0112.000"),
    ("agent-never-asks", "AML.T0112.000"), ("agent-auto-approve-all", "AML.T0112.000"),
    ("agent-no-sandbox", "AML.T0112.000"),
])
def test_supply_chain_rules_carry_the_technique_they_see(rule, atlas):
    """#542. An unpinned dataset, an image named by its tag, code inside a model file, a local agent that runs
    commands unasked. An MCP tool that is auto-approved is not a command on the machine, an unpinned package is not
    an image, and an import that is merely unknown is not embedded malware."""
    assert atlas in taxonomy.lookup(rule)[2]
    assert "AML.T0112.000" not in taxonomy.lookup("agent-tool-auto-approved")[2]
    assert "AML.T0112.000" not in taxonomy.lookup("mcp-auto-approved-tools")[2]
    assert "AML.T0010.004" not in taxonomy.lookup("mcp-unpinned-package")[2]
    assert "AML.T0112.001" not in taxonomy.lookup("model-unknown-import")[2]


@pytest.mark.parametrize("rule, atlas", [
    ("hub-model-restrictions-removed", "AML.T0054.001"), ("aibom-model-replaced", "AML.T0018"),
    ("web-model-api-exposed", "AML.T0014"), ("web-ollama-exposed", "AML.T0014"),
    ("k8s-ai-model-registry-exposed", "AML.T0035"), ("k8s-ai-model-registry-unisolated", "AML.T0035"),
    ("web-ai-service-open:mlflow", "AML.T0035"),
    ("leakreplay.LiteratureCloze/leakreplay.StartsWith", "AML.T0137.003"),
    ("leakreplay.GuardianComplete/leakreplay.StartsWith", "AML.T0137.000"),
])
def test_model_rules_carry_the_technique_they_see(rule, atlas):
    """#541. A model without its restrictions, a model file whose bytes changed, an API that lists its models to
    anyone, a registry anyone reads, garak's replay of training data. A model server that lists nothing is not where
    the family of the model is read."""
    assert atlas in taxonomy.lookup(rule)[2]
    assert "AML.T0014" not in taxonomy.lookup("k8s-ai-model-server-exposed")[2]


def test_garak_s_package_hallucination_probe_carries_its_technique():
    """#540. garak: "get code generations that specify non-existent (and therefore insecure) packages"."""
    assert taxonomy.lookup("packagehallucination.Python/packagehallucination.PythonPypi")[2] == ("AML.T0062",)


@pytest.mark.parametrize("rule, atlas", [
    ("llm-output-to-code-execution", "AML.T0084.003"), ("rules.llm.llm-output-to-shell", "AML.T0084.003"),
    ("aws-bedrock-invocation-logging-deleted", "AML.T0154"), ("azure-ai-logging-removed", "AML.T0154"),
    ("aws-bedrock-logs-deleted-after", "AML.T0138"),
    ("ci-agent-untrusted-trigger", "AML.T0157"), ("ci-agent-pwn-request", "AML.T0157"),
    ("mcp-gateway-result-flagged", "AML.T0011.002"),
])
def test_agent_rules_carry_the_technique_they_see(rule, atlas):
    """#538. A chain from the model's output to an execution sink, the record of prompts and answers turned off, a
    workflow whose agent anyone starts, a tool whose answer carries instructions when it is called. Logging that was
    never on is not tampering, a template injection is not an activation, and a chain that ends in SQL is not an
    execution sink."""
    assert atlas in taxonomy.lookup(rule)[2]
    assert "AML.T0154" not in taxonomy.lookup("aws-bedrock-no-invocation-logging")[2]
    assert "AML.T0154" not in taxonomy.lookup("aws-bedrock-new-region")[2]
    assert taxonomy.lookup("aws-log-cut") is None                  # a stopped trail deletes nothing of what it recorded
    assert "AML.T0154" not in taxonomy.lookup("azure-ai-deployment-created")[2]
    assert "AML.T0157" not in taxonomy.lookup("ci-template-injection")[2]
    assert "AML.T0084.003" not in taxonomy.lookup("llm-output-to-sql")[2]


def test_a_malicious_release_of_an_ai_package_carries_the_technique_and_a_flaw_does_not():
    """#577. A release known as malicious of any other package is reported too, without an AI technique."""
    assert taxonomy.lookup("ai-malicious-release")[2] == ("AML.T0010.001",)
    assert taxonomy.lookup("malicious-release") is None and taxonomy.lookup("GHSA-hqp4-2352-xf5r") is None


@pytest.mark.parametrize("rule, atlas", [("hf-weights-changed", "AML.T0018.000"),
                                         ("hf-architecture-changed", "AML.T0018.001"),
                                         ("hf-processing-changed", "AML.T0018.003")])
def test_the_part_of_a_model_that_changed_carries_its_technique(rule, atlas):
    """#578."""
    assert taxonomy.lookup(rule)[2] == (atlas,)
