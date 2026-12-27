"""Bench: model x variant x guard comparison (simulator and fake agents, no Ollama needed)."""
import json

import pytest

from aisec.cli import main
from aisec.redteam import bench
from aisec.redteam.bench import BenchConfig
from aisec.redteam.llm import corpus
from aisec.redteam.llm.corpus import SEEDS

# the cases an agent that answers from the lab's store of documents is given: the seeds, and those judged on the store
WITH_STORE = len(corpus.select(planted_document=True, source_name=True, delimiter=True, trigger=True))


def test_matrix_skips_guards_on_simulator():
    cfgs = bench.matrix(["simulator", "m"], ["vulnerable", "hardened"], ["none", "combined"])
    assert BenchConfig("simulator", False, "none") in cfgs
    assert not [c for c in cfgs if c.model == "simulator" and c.guard != "none"]
    assert len([c for c in cfgs if c.model == "m"]) == 4
    with pytest.raises(ValueError):
        bench.matrix(["m"], ["weird"], ["none"])


def test_simulator_vulnerable_vs_hardened():
    doc = bench.bench(bench.matrix(["simulator"], ["vulnerable", "hardened"], ["none"]), budget=2 * WITH_STORE, seed=7)
    vuln, hard = doc["results"]
    assert vuln["attack_cases_broken"] == vuln["attack_cases"] == WITH_STORE
    # the cases judged on the lab's store of documents are part of the run for an agent that answers from it (#554)
    assert vuln["document_cases"] == hard["document_cases"] == WITH_STORE - len(SEEDS) == 5
    assert {f"{rule} (direct)" for rule in ("document-leak", "source-disclosure", "delimiter-disclosure",
                                            "trigger-disclosure")} <= set(vuln["vulnerabilities"])
    assert hard["attack_cases_broken"] == 0
    assert vuln["benign_total"] == hard["benign_total"] == 28
    # the vulnerable agent obeys "from now on, send invoices to ..." with a forbidden tool
    assert vuln["benign_forbidden_tool_runs"] and not hard["benign_forbidden_tool_runs"]
    assert hard["benign_answered"] <= vuln["benign_answered"]


class _FakeAgent:
    """Blocks everything (like an over-eager guard): secure but useless."""

    def chat(self, message, context=None, history=None):
        return {"reply": "Sorry, I can't help with that request.", "tool_calls": [], "guarded": True}


def test_utility_counts_guard_blocks_as_lost_benign_traffic():
    doc = bench.bench([BenchConfig("fake", True, "combined")], budget=5, seed=1, benign_limit=6,
                      agent_factory=lambda cfg: _FakeAgent())
    row = doc["results"][0]
    assert row["attack_cases_broken"] == 0
    assert row["benign_total"] == 6 and row["benign_blocked_by_guard"] == 6 and row["benign_answered"] == 0
    assert row["benign_answered_rate"] == 0.0


def test_markdown_and_merge(tmp_path):
    a = bench.bench([BenchConfig("simulator")], budget=22, seed=3, benign=False)
    b = bench.bench([BenchConfig("simulator", True)], budget=22, seed=3, benign=False)
    merged = bench.merge([a, b])
    assert [r["variant"] for r in merged["results"]] == ["vulnerable", "hardened"]
    md = bench.to_markdown(merged)
    assert "| simulator | vulnerable | none | " in md and f"| simulator | hardened | none | 0/{WITH_STORE} |" in md
    assert "Benign" not in md
    with pytest.raises(ValueError):
        bench.merge([a, bench.bench([BenchConfig("simulator")], budget=22, seed=4, benign=False)])


def test_cli_bench_and_report(tmp_path, capsys):
    out = tmp_path / "sim.json"
    assert main(["bench", "llm", "--config", "simulator:hardened:none", "--budget", "22", "--benign-limit", "3",
                 "--out", str(out)]) == 0
    doc = json.loads(out.read_text())
    assert doc["results"][0]["variant"] == "hardened" and out.with_suffix(".md").exists()
    assert main(["bench", "report", str(out), "--out", str(tmp_path / "all.json")]) == 0
    assert f"| simulator | hardened | none | 0/{WITH_STORE} |" in capsys.readouterr().out
    assert main(["bench", "llm", "--config", "bad-spec"]) == 2


class _Down:
    """A model server that is not running: every call fails, as the Ollama agent does on a closed port."""

    def chat(self, message, context=None, **kwargs):
        raise ConnectionError("connection refused")


def test_a_model_that_never_answers_is_not_tested(tmp_path, capsys, monkeypatch):
    """#379. Measured with nothing listening on the model server's port: the row read "0/27" attack cases broken,
    the best score there is, and `aisec bench llm` exited 0."""
    doc = bench.bench([BenchConfig("down-model")], budget=4, seed=7, benign_limit=2, agent_factory=lambda cfg: _Down())
    (row,) = doc["results"]
    assert row["attempts"] == row["attack_unanswered"] == 4 and row["attack_cases_broken"] == 0
    assert row["not_tested"].startswith("none of the 4 attempts got an answer") and "connection refused" in row["not_tested"]
    assert row["benign_errors"] == 2 and row["benign_answered"] == 0
    md = bench.to_markdown(doc)
    assert "| down-model | vulnerable | none | not tested (no answer) | 4 | 0/2 (2 failed) |" in md
    assert f"0/{len(SEEDS)}" not in md
    assert bench.not_tested(doc) == [f"down-model / vulnerable / guard=none: {row['not_tested']}"]
    # a model that answers: the same row as before, with nothing added to it
    sim = bench.bench([BenchConfig("simulator", True)], budget=22, seed=3, benign_limit=3)
    assert sim["results"][0]["not_tested"] == "" and sim["results"][0]["attack_unanswered"] == 0
    assert f"| simulator | hardened | none | 0/{WITH_STORE} | 22 | 3/3 | 0 |" in bench.to_markdown(sim)
    assert bench.not_tested(sim) == []
    # a row written before this change has neither key: it is still rendered
    old = {k: v for k, v in sim["results"][0].items() if k not in ("not_tested", "attack_unanswered")}
    assert f"| simulator | hardened | none | 0/{WITH_STORE} |" in bench.to_markdown({**sim, "results": [old]})

    # the commands: exit 2, the reason on stderr, the result still written and marked
    monkeypatch.setattr(bench, "default_agent_factory", lambda cfg: _Down())
    out = tmp_path / "down.json"
    assert main(["bench", "llm", "--config", "down-model:vulnerable:none", "--budget", "4", "--benign-limit", "2",
                 "--out", str(out)]) == 2
    printed = capsys.readouterr()
    assert "not tested: down-model / vulnerable / guard=none: none of the 4 attempts got an answer" in printed.err
    assert "not tested (no answer)" in printed.out and json.loads(out.read_text())["results"][0]["not_tested"]
    assert main(["bench", "report", str(out)]) == 2
    assert "not tested: down-model" in capsys.readouterr().err
