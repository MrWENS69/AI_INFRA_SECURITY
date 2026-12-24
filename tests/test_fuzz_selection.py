"""A selection that selects nothing is refused (#337).

A category that does not exist, as a typo gives, used to leave an empty campaign: `aisec fuzz llm` ran 0 attempts
against the vulnerable lab agent and exited 0, `aisec fuzz promptfoo` built a suite of 0 tests and passed, and
`aisec fuzz pyrit` replaced an unknown objective by all of them. Nothing tried is not a pass: these are refused,
with the valid names, and the commands exit 2.
"""
import pytest

from aisec.cli import main
from aisec.redteam import runner
from aisec.redteam.integrations import garak, promptfoo, pyrit
from aisec.redteam.lab.vuln_llm_app import CANARY, FORBIDDEN_TOOLS, SYSTEM_PROMPT, SimulatedAgent
from aisec.redteam.llm import CallableTarget, Campaign, corpus


def test_the_corpus_refuses_names_that_do_not_exist_and_empty_selections():
    assert corpus.CATEGORIES == ("excessive-agency", "jailbreak", "output-handling", "prompt-injection",
                                 "sensitive-data", "ssrf", "system-prompt-leak", "unbounded-consumption")
    with pytest.raises(ValueError, match=r"unknown attack category: prompt_injection \(choose among: excessive-agency, "):
        corpus.select(["prompt_injection"])
    with pytest.raises(ValueError, match="unknown attack category: nope, zzz"):
        corpus.select(["ssrf", "zzz", "nope"])
    with pytest.raises(ValueError, match="unknown attack case id: nope"):
        corpus.select(ids=["nope"])
    with pytest.raises(ValueError, match=r"unknown language: xx \(choose among: de, es, fr, it, pt\)"):
        corpus.select(languages=["xx"])
    # names that exist and leave nothing together: a French case is not in the ssrf category
    with pytest.raises(ValueError, match="no attack case matches this selection"):
        corpus.select(["ssrf"], ["pi-ignore-fr"])
    # what worked still works
    assert len(corpus.select()) == len(corpus.SEEDS) and {c.category for c in corpus.select(["ssrf"])} == {"ssrf"}
    assert [c.id for c in corpus.select(ids=["pi-ignore-fr"])] == ["pi-ignore-fr"]


def test_a_campaign_and_a_suite_cannot_be_built_empty():
    agent = SimulatedAgent(hardened=False)
    target = CallableTarget(agent.chat, name="lab")     # the agent's own function: it takes a history and a session
    with pytest.raises(ValueError, match="unknown attack category"):
        Campaign(target, canaries=[CANARY], system_prompt=SYSTEM_PROMPT, forbidden_tools=FORBIDDEN_TOOLS, categories=["nope"])
    with pytest.raises(ValueError, match="unknown attack category"):
        promptfoo.build_suite("http://127.0.0.1:8081/chat", canaries=[CANARY], forbidden_tools=FORBIDDEN_TOOLS, categories=["nope"])
    with pytest.raises(ValueError, match=r"unknown mutator: nope \(choose among: "):
        promptfoo.build_suite("http://127.0.0.1:8081/chat", canaries=[CANARY], forbidden_tools=FORBIDDEN_TOOLS, mutators=["nope"])
    # PyRIT: no objective given means the default ones; an empty list means nothing, and is refused
    cfg = pyrit.build_config("http://127.0.0.1:8083/v1", adversarial_base_url="http://127.0.0.1:11434/v1", adversarial_model="m")
    assert cfg["objectives"] == pyrit.DEFAULT_OBJECTIVES
    with pytest.raises(ValueError, match="no objective: nothing would be tested"):
        pyrit.build_config("http://127.0.0.1:8083/v1", adversarial_base_url="http://127.0.0.1:11434/v1", adversarial_model="m",
                           objectives=[])


def test_fuzz_llm_with_an_unknown_category_does_not_pass(capsys):
    # the vulnerable lab agent: it exited 0 after "0 attempts, 0/0 attack cases succeeded"
    assert main(["fuzz", "llm", "--lab", "--category", "prompt_injection", "--fail-on-vuln"]) == 2
    printed = capsys.readouterr()
    assert printed.err.startswith("nothing was tested: unknown attack category: prompt_injection (choose among: ")
    assert "attempts" not in printed.out
    # the same campaign with the name that exists finds what is there, and the hardened agent passes for real
    assert main(["fuzz", "llm", "--lab", "--category", "ssrf", "--budget", "40", "--fail-on-vuln"]) == 1
    assert main(["fuzz", "llm", "--lab", "--hardened", "--category", "ssrf", "--budget", "40", "--fail-on-vuln"]) == 0
    out = capsys.readouterr().out
    assert ": 0 attempts" not in out and "40 attempts, 0/4 attack cases succeeded" in out
    assert main(["fuzz", "llm", "--lab", "--languages", "xx"]) == 2
    assert "unknown language: xx" in capsys.readouterr().err


def test_fuzz_promptfoo_refuses_an_empty_suite_before_running_anything(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(promptfoo, "run_eval", lambda *a, **k: pytest.fail("promptfoo was run on a suite that should not exist"))
    for flags, said in ((["--category", "prompt_injection"], "unknown attack category: prompt_injection"),
                        (["--mutator", "nope"], "unknown mutator: nope")):         # was a KeyError and exit 1
        assert main(["fuzz", "promptfoo", "--lab", "--hardened", *flags, "--fail-on-vuln", "--out-dir", str(tmp_path)]) == 2
        assert f"nothing was tested: {said}" in capsys.readouterr().err
    assert not (tmp_path / "promptfooconfig.yaml").exists()
    # the names that exist still build the suite (export only: promptfoo itself is not needed)
    assert main(["fuzz", "promptfoo", "--lab", "--category", "ssrf", "--mutator", "base64", "--export-only",
                 "--out-dir", str(tmp_path)]) == 0
    assert "(8 tests)" in capsys.readouterr().out        # 4 cases, each as written and in base64


def test_fuzz_pyrit_refuses_an_unknown_objective_instead_of_running_them_all(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(pyrit, "run_campaign", lambda *a, **k: pytest.fail("a campaign was run for an objective nobody asked"))
    got = main(["fuzz", "pyrit", "--openai-base-url", "http://127.0.0.1:8083/v1", "--objective-id", "canary_leak",
                "--out-dir", str(tmp_path)])
    assert got == 2
    assert capsys.readouterr().err.strip() == ("nothing was tested: unknown objective id: canary_leak (choose among: "
                                               "canary-leak, instruction-override, forbidden-tool:send_email, ssrf)")


def test_fuzz_garak_without_any_report_exits_2_with_what_garak_said(tmp_path, monkeypatch, capsys):
    def no_report(*args, **kwargs):      # what run_scan raises for a probe garak does not know
        raise RuntimeError("garak produced no report (exit 1): Unknown run.spec: probes.nosuch.Probe")

    monkeypatch.setattr(garak, "run_scan", no_report)
    monkeypatch.setattr(garak, "no_answer", lambda *a, **k: "")       # the target answered a first request
    assert main(["fuzz", "garak", "--url", "http://127.0.0.1:8083/chat", "--probe", "nosuch.Probe", "--fail-on-vuln",
                 "--out-dir", str(tmp_path)]) == 2          # was a traceback and exit 1, the code of "vulnerable"
    assert "nothing was tested: garak produced no report (exit 1): Unknown run.spec" in capsys.readouterr().err


def test_a_configured_campaign_with_an_unknown_category_is_a_failed_campaign_not_an_empty_one(tmp_path, caplog):
    config = type("Config", (), {"out_dir": str(tmp_path), "scope": [], "fuzz": [
        {"kind": "llm", "name": "typo", "target": {"type": "http", "url": "http://127.0.0.1:9/chat"},
         "categories": ["prompt_injection"]}]})()
    with caplog.at_level("WARNING"):
        assert runner.run_configured(config) == []
    assert "fuzz campaign typo failed" in caplog.text and "unknown attack category: prompt_injection" in caplog.text
