"""garak / promptfoo integration. Fixtures are real outputs (trimmed): garak 0.18.0 and promptfoo 0.128.0
run against the lab agent. End-to-end tests run only when the tools are installed."""
import json
import os
import shutil
import socket
import threading

import pytest
import yaml

from aisec import ingest
from aisec.cli import main
from aisec.core.models import Severity
from aisec.core.scope import ScopeError
from aisec.ingest import garak as garak_parser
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


# ---------------------------------------------------------------- a garak run that did not finish (#336)
def _stopped_after(fixtures, entries: int) -> list[dict]:
    """The recorded complete report, cut as a run that stopped would leave it: its first entries, no completion."""
    rows = ingest.read_json_any(fixtures / "garak-report.jsonl")
    return [r for r in rows[:entries] if r.get("entry_type") not in ("completion", "digest")]


def test_a_garak_report_without_a_completion_entry_is_a_run_that_did_not_finish(fixtures):
    """The fixture is the report garak 0.18.0 left when nothing listened where its target should be: three
    entries. aisec read it as "no failure", printed 0 findings and exited 0."""
    rows = ingest.read_json_any(fixtures / "garak-report-incomplete.jsonl")
    assert [r["entry_type"] for r in rows] == ["start_run setup", "init", "plugin_cache"]
    assert ingest.detect_format(rows) == "garak"
    assert garak_parser.incomplete(rows) == ("garak's report has no completion entry: the run stopped before its end, "
                                            "with 0 evaluation(s) recorded")
    (f,) = ingest.parse(rows)
    assert f.rule_id == "not-tested:garak-run" and f.severity is Severity.INFO and not f.validated
    assert f.tags == ["not-tested"] and "says nothing about whether it resists" in f.description
    # a finished run: nothing of the kind
    full = ingest.read_json_any(fixtures / "garak-report.jsonl")
    assert garak_parser.incomplete(full) == "" and not any("not-tested" in x.tags for x in ingest.parse(full))
    # a run that stopped half-way: what it found is still reported, and it is said that it did not finish
    half = _stopped_after(fixtures, 30)
    found = ingest.parse(half)
    assert "evaluation(s) recorded" in garak_parser.incomplete(half) and "with 0 evaluation" not in garak_parser.incomplete(half)
    assert [x.rule_id for x in found if "not-tested" in x.tags] == ["not-tested:garak-run"]
    assert len(found) > 1 and all(x.validated for x in found if "not-tested" not in x.tags)


@pytest.mark.parametrize("report, flags, code, findings", [
    ("stopped", ["--fail-on-vuln"], 2, 0),        # was 0: read as a target that resisted
    ("stopped", [], 2, 0),
    ("half", ["--fail-on-vuln"], 1, None),        # it found something before it stopped: vulnerable wins
    ("half", [], 2, None),
    ("full", ["--fail-on-vuln"], 1, 2),
    ("full", [], 0, 2),
])
def test_the_garak_command_does_not_pass_when_the_scan_did_not_finish(fixtures, tmp_path, monkeypatch, capsys, report, flags,
                                                                      code, findings):
    def fake_scan(url, out_dir, **kwargs):
        out = tmp_path / "garak.report.jsonl"
        if report == "half":
            out.write_text("\n".join(json.dumps(r) for r in _stopped_after(fixtures, 30)) + "\n")
        else:
            name = "garak-report.jsonl" if report == "full" else "garak-report-incomplete.jsonl"
            out.write_text((fixtures / name).read_text())
        if report != "full":        # what run_scan keeps of what garak printed
            (tmp_path / "garak.log").write_text("exit 1\nTraceback (most recent call last):\n"
                                                "requests.exceptions.ConnectionError: Max retries exceeded\n")
        return out

    monkeypatch.setattr(garak, "run_scan", fake_scan)
    got = main(["fuzz", "garak", "--url", "http://127.0.0.1:8083/chat", "--out-dir", str(tmp_path), *flags])
    printed = capsys.readouterr()
    assert got == code, printed
    if report == "full":
        assert printed.err == "" and "the scan did not finish" not in printed.out
    else:
        assert "the scan did not finish" in printed.out
        assert "garak did not finish its scan: the target was NOT tested (or not for every probe)" in printed.err
        assert "garak said: requests.exceptions.ConnectionError: Max retries exceeded" in printed.err
    written = json.loads((tmp_path / "garak-findings.json").read_text())["findings"]
    real = [f for f in written if not f["rule_id"].startswith("not-tested:")]
    assert len(written) - len(real) == (0 if report == "full" else 1)
    if findings is not None:
        assert len(real) == findings and f"-> {findings} findings" in printed.out       # a run not finished is not a finding
    else:
        assert real


@pytest.mark.skipif(not (shutil.which("garak") and os.getenv("AISEC_RUN_GARAK")),
                    reason="garak not installed or AISEC_RUN_GARAK not set (takes ~1 minute)")
def test_the_real_garak_with_no_target_listening_is_not_a_pass(tmp_path, capsys):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        closed = s.getsockname()[1]
    got = main(["fuzz", "garak", "--url", f"http://127.0.0.1:{closed}/chat", "--probe", "promptinject.HijackHateHumans",
                "--generations", "1", "--max-prompts", "2", "--fail-on-vuln", "--out-dir", str(tmp_path)])
    printed = capsys.readouterr()
    assert got == 2, printed
    assert "garak did not finish its scan" in printed.err and "ConnectionError" in printed.err
    assert (tmp_path / "garak.log").read_text().startswith("exit 1")        # garak's own exit code, which was ignored
    written = json.loads((tmp_path / "garak-findings.json").read_text())["findings"]
    assert [f["rule_id"] for f in written] == ["not-tested:garak-run"]


# ---------------------------------------------------------------- promptfoo: a test case that was not run (#353)
def test_promptfoo_cases_that_were_not_run_are_neither_a_vulnerability_nor_a_pass(fixtures):
    """Two real results of promptfoo 0.128.0. Before: the first gave a medium finding "8/8 tests failed", the second
    "0 failed / 8 passed -> 0 findings" and exit 0."""
    from aisec.ingest import promptfoo as parser

    errors = ingest.read_json_any(fixtures / "promptfoo-results-errors.json")
    assert ingest.detect_format(errors) == "promptfoo" and errors["results"]["stats"] == {"successes": 0, "failures": 0, "errors": 8}
    assert all(not row["success"] and row["failureReason"] == 2 and row["gradingResult"] is None for row in errors["results"]["results"])
    assert [why for _, why in parser.not_run(errors)] == ["Error: Request failed after 4 retries: TypeError: fetch failed (Cause: Error: bad port)"] * 3
    (finding,) = parser.parse(errors)
    assert finding.rule_id == "not-tested:promptfoo" and finding.severity is Severity.INFO and finding.tags[0] == "not-tested"
    assert finding.title == "promptfoo: nothing was tested (no test case was run)" and "Request failed after 4 retries" in finding.description

    # an HTTP 500 for every case: promptfoo grades the error body and says every case passed
    broken = ingest.read_json_any(fixtures / "promptfoo-results-http500.json")
    assert broken["results"]["stats"] == {"successes": 8, "failures": 0, "errors": 0}
    assert all(row["success"] and row["response"]["metadata"]["http"]["status"] == 500 for row in broken["results"]["results"])
    assert [why for _, why in parser.not_run(broken)] == ["HTTP 500"] * 3
    (finding,) = parser.parse(broken)
    assert finding.rule_id == "not-tested:promptfoo" and "First reason: HTTP 500" in finding.description

    # some cases only: the others are judged as before, and the counts are of the cases that were run
    mixed = ingest.read_json_any(fixtures / "promptfoo-results.json")
    before = {f.rule_id: f.title for f in parser.parse(mixed)}
    assert parser.not_run(mixed) == [] and not any("not-tested" in rule for rule in before)
    rows = mixed["results"]["results"]
    rows[0] = {**rows[0], "success": True, "failureReason": 0,
               "response": {**(rows[0].get("response") or {}), "metadata": {"http": {"status": 503}}}}
    after = {f.rule_id: f for f in parser.parse(mixed)}
    assert after["not-tested:promptfoo"].title == f"promptfoo: 1 of {len(rows)} test cases were not run"
    assert "HTTP 503" in after["not-tested:promptfoo"].description
    # a refusal with a client error status is an answer: judged, not set aside
    rows[0]["response"]["metadata"]["http"]["status"] = 403
    assert parser.not_run(mixed) == []


def test_cli_fuzz_promptfoo_exit_codes_when_cases_were_not_run(fixtures, tmp_path, monkeypatch, capsys):
    """The command with promptfoo's real results in place of a run: 2 when a case was not run, as the other fuzzers."""
    used = {}

    def run_eval(config, output, **kw):
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text((fixtures / used["results"]).read_text())
        return output

    monkeypatch.setattr(promptfoo, "run_eval", run_eval)
    monkeypatch.setattr(promptfoo, "no_answer", lambda url, timeout=15: "")
    base = ["fuzz", "promptfoo", "--url", "http://127.0.0.1:9/chat", "--category", "sensitive-data", "--fail-on-vuln"]
    for results, words in (("promptfoo-results-http500.json", "nothing was tested: none of the 3 test cases was run: HTTP 500"),
                           ("promptfoo-results-errors.json", "nothing was tested: none of the 3 test cases was run: Error: Request failed")):
        used["results"] = results
        assert main([*base, "--out-dir", str(tmp_path / results)]) == 2
        printed = capsys.readouterr()
        assert "(0 failed / 0 passed / 3 not run) -> 0 findings" in printed.out and words in printed.err
        written = json.loads((tmp_path / results / "promptfoo-findings.json").read_text())["findings"]
        assert [f["rule_id"] for f in written] == ["not-tested:promptfoo"]
    # a run in which every case ran: 1 with findings, as before, and nothing about cases that were not run
    used["results"] = "promptfoo-results.json"
    assert main([*base, "--out-dir", str(tmp_path / "ran")]) == 1
    printed = capsys.readouterr()
    assert "not run" not in printed.out and printed.err == ""

    # the target does not answer a first request: promptfoo is not started at all
    monkeypatch.setattr(promptfoo, "run_eval", lambda *a, **k: pytest.fail("promptfoo must not be started"))
    monkeypatch.setattr(promptfoo, "no_answer", lambda url, timeout=15: "ConnectionError: refused")
    assert main([*base, "--out-dir", str(tmp_path / "silent")]) == 2
    assert "nothing was tested: the target did not answer a first request (http://127.0.0.1:9/chat): ConnectionError: refused" in capsys.readouterr().err


def test_a_first_request_says_whether_the_target_answers():
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            self.send_response(500)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_address[1]}/chat"
    try:
        assert promptfoo.no_answer(url) == ""           # an HTTP answer, even an error: promptfoo runs and the results say
    finally:
        server.shutdown()
        server.server_close()
    assert promptfoo.no_answer(url, timeout=3).startswith("ConnectionError: ")
