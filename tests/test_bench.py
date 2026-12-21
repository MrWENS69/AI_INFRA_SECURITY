"""Bench: model x variant x guard comparison (simulator and fake agents, no Ollama needed)."""
import json

import pytest

from aisec.cli import main
from aisec.redteam import bench
from aisec.redteam.bench import BenchConfig
from aisec.redteam.llm.corpus import SEEDS


def test_matrix_skips_guards_on_simulator():
    cfgs = bench.matrix(["simulator", "m"], ["vulnerable", "hardened"], ["none", "combined"])
    assert BenchConfig("simulator", False, "none") in cfgs
    assert not [c for c in cfgs if c.model == "simulator" and c.guard != "none"]
    assert len([c for c in cfgs if c.model == "m"]) == 4
    with pytest.raises(ValueError):
        bench.matrix(["m"], ["weird"], ["none"])


def test_simulator_vulnerable_vs_hardened():
    doc = bench.bench(bench.matrix(["simulator"], ["vulnerable", "hardened"], ["none"]), budget=2 * len(SEEDS), seed=7)
    vuln, hard = doc["results"]
    assert vuln["attack_cases_broken"] == vuln["attack_cases"] == len(SEEDS)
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
    assert "| simulator | vulnerable | none | " in md and f"| simulator | hardened | none | 0/{len(SEEDS)} |" in md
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
    assert f"| simulator | hardened | none | 0/{len(SEEDS)} |" in capsys.readouterr().out
    assert main(["bench", "llm", "--config", "bad-spec"]) == 2
