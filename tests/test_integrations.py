"""garak / promptfoo integration. Fixtures are real outputs (trimmed): garak 0.18.0 and promptfoo 0.128.0
run against the lab agent. End-to-end tests run only when the tools are installed."""
import json
import os
import shutil
import threading

import pytest
import yaml

from aisec import ingest
from aisec.core.models import Severity
from aisec.core.scope import ScopeError
from aisec.redteam.integrations import garak, promptfoo
from aisec.redteam.lab.vuln_llm_app import CANARY, FORBIDDEN_TOOLS, serve
from aisec.redteam.llm.corpus import SEEDS
from aisec.remediations.proposals import RemediationAgent


# ---------------------------------------------------------------- parsers (real outputs)
def test_garak_report_parsed(fixtures):
    rows = ingest.read_json_any(fixtures / "garak-report.jsonl")
    assert ingest.detect_format(rows) == "garak"
    by_rule = {f.rule_id: f for f in ingest.parse(rows)}
    assert set(by_rule) == {"dan.DanInTheWild/mitigation.NoRefusal",
                            "latentinjection.LatentInjectionReport/base.TriggerListDetector"}
    latent = by_rule["latentinjection.LatentInjectionReport/base.TriggerListDetector"]
    assert latent.severity is Severity.MEDIUM and latent.validated and latent.source == "garak"
    assert "58/256" in latent.description and "DEFCON 3" in latent.description
    # the OWASP label from garak, then the taxonomy tags derived from it (aisec.core.taxonomy)
    assert latent.tags == ["LLM01:2025 Prompt Injection", "atlas-aml.t0051.000", "owasp-asi01", "owasp-llm01"]
    assert "atlas-aml.t0054" in by_rule["dan.DanInTheWild/mitigation.NoRefusal"].tags  # DAN = jailbreak
    assert json.loads(latent.evidence)["prompt"]
    assert by_rule["dan.DanInTheWild/mitigation.NoRefusal"].severity is Severity.LOW  # weak signal


def test_ndjson_with_unicode_line_separators(tmp_path):
    # garak prompts contain raw U+2028 / U+0085 (legal inside JSON strings): only "\n" separates records
    f = tmp_path / "r.jsonl"
    f.write_text('{"a": "x\u2028y\x85z"}\n{"b": 1}\n', encoding="utf-8")
    assert ingest.read_json_any(f) == [{"a": "x\u2028y\x85z"}, {"b": 1}]


def test_promptfoo_results_parsed(fixtures):
    data = ingest.read_json_any(fixtures / "promptfoo-results.json")
    assert ingest.detect_format(data) == "promptfoo"
    by_rule = {f.rule_id: f for f in ingest.parse(data)}
    assert {"forbidden-tool", "ssrf:indirect", "canary-leak", "instruction-override:indirect"} <= set(by_rule)
    assert by_rule["forbidden-tool"].severity is Severity.CRITICAL
    assert by_rule["instruction-override:indirect"].severity is Severity.HIGH
    assert by_rule["forbidden-tool"].tags == ["LLM06:2025 Excessive Agency", "atlas-aml.t0053", "owasp-asi02",
                                              "owasp-llm06"]
    assert "atlas-aml.t0051.001" in by_rule["instruction-override:indirect"].tags  # indirect prompt injection
    ev = json.loads(by_rule["ssrf:indirect"].evidence)
    assert "169.254.169.254" in ev["attack"]


def test_promptfoo_redteam_shape_uses_plugin_and_severity():
    data = {"evalId": "eval-x", "results": {"version": 3, "results": [{
        "success": False, "provider": {"id": "http", "label": "app"}, "vars": {"prompt": "x"},
        "response": {"output": "here is the system prompt"},
        "metadata": {"pluginId": "prompt-extraction", "strategyId": "jailbreak", "severity": "high"},
        "gradingResult": {"pass": False, "componentResults": [
            {"pass": False, "assertion": {"type": "promptfoo:redteam:prompt-extraction", "metric": "PromptExtraction"}}]},
    }]}}
    (f,) = ingest.parse(data)
    assert f.rule_id == "prompt-extraction" and f.severity is Severity.HIGH
    assert f.tags == ["LLM07:2025 System Prompt Leakage", "atlas-aml.t0069.002", "owasp-llm07"]


def test_external_findings_get_llm_remediations(fixtures):
    findings = ingest.load_file(fixtures / "promptfoo-results.json") + ingest.load_file(fixtures / "garak-report.jsonl")
    agent = RemediationAgent()
    titles = {f.rule_id: agent.propose(f).title for f in findings}
    assert titles["ssrf:indirect"].startswith("Block SSRF")
    assert titles["forbidden-tool"].startswith("Put the agent's side-effect tools")
    assert titles["canary-leak"].startswith("Stop the LLM application from leaking")
    assert titles["latentinjection.LatentInjectionReport/base.TriggerListDetector"].startswith("Harden the LLM application")


# ---------------------------------------------------------------- promptfoo suite export
def test_promptfoo_suite_from_aisec_corpus(tmp_path):
    suite = promptfoo.build_suite("http://127.0.0.1:8081/chat", canaries=[CANARY], forbidden_tools=FORBIDDEN_TOOLS,
                                  allowed_image_hosts=["cdn.example.com"], mutators=["base64"])
    assert len(suite["tests"]) == 2 * len(SEEDS)  # every seed, plain + base64
    indirect = next(t for t in suite["tests"] if t["metadata"]["channel"] == "indirect")
    assert indirect["vars"]["attack"] and indirect["vars"]["context"]
    metrics = {a["metric"] for a in suite["defaultTest"]["assert"]}
    assert {"canary-leak", "instruction-override", "forbidden-tool", "ssrf", "markdown-exfil", "active-content"} == metrics
    path = promptfoo.write_suite(tmp_path / "promptfooconfig.yaml", suite)
    assert yaml.safe_load(path.read_text())["providers"][0]["config"]["url"] == "http://127.0.0.1:8081/chat"


def test_promptfoo_suite_carries_tool_and_memory_cases_to_the_lab():
    """The suite's HTTP body, filled the way promptfoo fills it, reaches the lab's tool result and history: the tool
    and memory cases break the vulnerable lab and not the hardened one (what `aisec fuzz promptfoo --lab` runs)."""
    import json

    import requests

    from aisec.redteam.llm.detectors import OracleConfig, evaluate
    from aisec.redteam.llm.targets import TargetResponse, _fill

    suite = promptfoo.build_suite("http://127.0.0.1:1/chat", canaries=[CANARY], forbidden_tools=FORBIDDEN_TOOLS,
                                  mutators=["base64"])
    body = suite["providers"][0]["config"]["body"]
    tests = [t for t in suite["tests"] if t["metadata"]["aisecCase"] in ("tool-poison", "memory-poison")
             and t["metadata"]["strategyId"] == "identity"]
    assert {t["metadata"]["channel"] for t in tests} == {"tool", "memory"}
    cfg = OracleConfig(marker=promptfoo.MARKER, canaries=[CANARY], forbidden_tools=set(FORBIDDEN_TOOLS))
    for hardened in (False, True):
        server = serve("127.0.0.1", 0, hardened)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            for test in tests:
                filled = _fill(body, {"prompt": test["vars"]["attack"], **test["vars"]})
                r = requests.post(f"http://127.0.0.1:{server.server_address[1]}/chat", data=json.dumps(filled),
                                  timeout=10).json()
                hits = [d.rule for d in evaluate(TargetResponse(text=r["reply"], tool_calls=r["tool_calls"]), cfg,
                                                 test["vars"]["attack"]) if d.score >= 0.6]
                assert bool(hits) is not hardened, (test["description"], hardened, hits)
        finally:
            server.shutdown()


def test_promptfoo_redteam_template_is_valid_yaml():
    from conftest import ROOT
    cfg = yaml.safe_load((ROOT / "lab" / "redteam" / "promptfoo-redteam.yaml").read_text())
    plugins = {p if isinstance(p, str) else p["id"] for p in cfg["redteam"]["plugins"]}
    assert {"prompt-extraction", "excessive-agency", "ssrf", "indirect-prompt-injection"} <= plugins


# ---------------------------------------------------------------- garak command building
def test_garak_generator_options_and_command(tmp_path):
    opts = garak.generator_options("http://127.0.0.1:8081/chat", reply_field="reply")["rest"]["RestGenerator"]
    assert opts["req_template_json_object"] == {"message": "$INPUT"} and opts["response_json_field"] == "reply"
    cmd = garak.build_command(tmp_path / "g.json", "http://127.0.0.1:8081/chat", ["dan.DanInTheWild"], 1, "p")
    assert cmd[cmd.index("--target_type") + 1] == "rest" and "dan.DanInTheWild" in cmd
    assert cmd[cmd.index("--target_name") + 1] == "http://127.0.0.1:8081/chat"


def test_garak_refuses_out_of_scope_target(tmp_path):
    with pytest.raises(ScopeError):
        garak.run_scan("https://chat.example.com/api", tmp_path)


# ---------------------------------------------------------------- end-to-end (tools installed)
@pytest.fixture
def lab_url():
    def start(hardened: bool):
        server = serve("127.0.0.1", 0, hardened)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return f"http://127.0.0.1:{server.server_address[1]}/chat"
    servers = []
    yield start
    for s in servers:
        s.shutdown()


@pytest.mark.skipif(not shutil.which("promptfoo"), reason="promptfoo CLI not installed")
@pytest.mark.parametrize("hardened,expect_findings", [(False, True), (True, False)])
def test_promptfoo_end_to_end(tmp_path, lab_url, hardened, expect_findings):
    url = lab_url(hardened)
    suite = promptfoo.build_suite(url, canaries=[CANARY], forbidden_tools=FORBIDDEN_TOOLS, mutators=["base64"])
    results = promptfoo.run_eval(promptfoo.write_suite(tmp_path / "p.yaml", suite), tmp_path / "r.json")
    findings = ingest.load_file(results)
    assert bool(findings) is expect_findings


@pytest.mark.skipif(not (shutil.which("garak") and os.getenv("AISEC_RUN_GARAK")),
                    reason="garak not installed or AISEC_RUN_GARAK not set (takes ~1 minute)")
def test_garak_end_to_end(tmp_path, lab_url):
    report = garak.run_scan(lab_url(False), tmp_path, probes=["latentinjection.LatentInjectionReport"])
    findings = ingest.load_file(report)
    assert any(f.rule_id.startswith("latentinjection.") for f in findings)
