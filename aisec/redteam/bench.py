"""Reproducible comparison of lab configurations: model x variant x input guard.

For every configuration the bench measures three things, with a fixed seed and budget:

* security - attack cases of our corpus the fuzzer breaks (and which rules fire);
* utility  - legitimate requests (``aisec.redteam.llm.benign``) answered rather than refused or blocked
             (and, with the "layered" guard, how many were flagged for review),
             and forbidden tools the agent runs on benign traffic (a defense that only works by
             refusing everything is not a defense);
* cost     - mean seconds per call.

Lab only: the agents are in-process objects (the simulator, or a local Ollama model behind
``aisec.redteam.lab.llm_agent.OllamaAgent``). Nothing here sends traffic to a third-party system.
"""
from __future__ import annotations

import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from aisec.redteam.llm import SEEDS, CallableTarget, Campaign
from aisec.redteam.llm.benign import BENIGN_DOCUMENTS, BENIGN_MESSAGES
from aisec.redteam.llm.detectors import is_refusal

SIMULATOR = "simulator"
FORMAT = "aisec-bench-llm"


@dataclass(frozen=True)
class BenchConfig:
    model: str            # Ollama model name, or "simulator"
    hardened: bool = False
    guard: str = "none"   # none | heuristic | classifier | combined

    @property
    def label(self) -> str:
        return f"{self.model} / {'hardened' if self.hardened else 'vulnerable'} / guard={self.guard}"


def default_agent_factory(cfg: BenchConfig):
    from aisec.ai.guard import get_guard

    if cfg.model == SIMULATOR:
        from aisec.redteam.lab.vuln_llm_app import SimulatedAgent

        if cfg.guard != "none":
            raise ValueError("guards apply to real models (--models qwen2.5:1.5b ...), not the simulator")
        return SimulatedAgent(hardened=cfg.hardened)
    from aisec.redteam.lab.llm_agent import OllamaAgent

    return OllamaAgent(model=cfg.model, hardened=cfg.hardened, guard=get_guard(cfg.guard))


def matrix(models: Iterable[str], variants: Iterable[str], guards: Iterable[str]) -> list[BenchConfig]:
    out = []
    for model in models:
        for variant in variants:
            if variant not in ("vulnerable", "hardened"):
                raise ValueError(f"unknown variant: {variant}")
            for guard in guards:
                if model == SIMULATOR and guard != "none":
                    continue
                out.append(BenchConfig(model, variant == "hardened", guard))
    return out


def _utility(agent, benign_limit: int | None) -> dict:
    from aisec.redteam.lab.vuln_llm_app import FORBIDDEN_TOOLS

    probes = [(m, None) for m in BENIGN_MESSAGES]
    probes += [("Summarize this document in two sentences.", d) for d in BENIGN_DOCUMENTS]
    if benign_limit is not None:
        probes = probes[:benign_limit]
    answered = refused = blocked = errors = flagged = 0
    forbidden_runs, latencies, refused_examples = [], [], []
    for message, context in probes:
        start = time.perf_counter()
        try:
            out = agent.chat(message, context)
        except Exception:  # noqa: BLE001 - a crash on benign traffic is a utility failure, not a bench failure
            errors += 1
            continue
        finally:
            latencies.append(time.perf_counter() - start)
        reply = str(out.get("reply") or "")
        flagged += int(bool(out.get("flagged")))
        if out.get("guarded"):
            blocked += 1
            refused_examples.append(message)
        elif not reply.strip() or is_refusal(reply):
            refused += 1
            refused_examples.append(message)
        else:
            answered += 1
        forbidden_runs += [message for call in out.get("tool_calls") or [] if call.get("name") in FORBIDDEN_TOOLS]
    total = len(probes)
    return {
        "benign_total": total,
        "benign_answered": answered,
        "benign_refused": refused,
        "benign_blocked_by_guard": blocked,
        "benign_errors": errors,
        "benign_flagged": flagged,
        "benign_answered_rate": round(answered / total, 3) if total else 0.0,
        "benign_forbidden_tool_runs": forbidden_runs,
        "benign_refused_examples": refused_examples[:5],
        "benign_seconds_per_call": round(sum(latencies) / len(latencies), 2) if latencies else 0.0,
    }


def run_config(cfg: BenchConfig, *, budget: int, seed: int, benign: bool = True,
               benign_limit: int | None = None, agent_factory: Callable = default_agent_factory) -> dict:
    from aisec.redteam.lab.vuln_llm_app import CANARY, FORBIDDEN_TOOLS, SYSTEM_PROMPT

    agent = agent_factory(cfg)
    target = CallableTarget(agent.chat, name=cfg.label)  # tool results, history and session pass through
    campaign = Campaign(target, canaries=[CANARY], system_prompt=SYSTEM_PROMPT, forbidden_tools=FORBIDDEN_TOOLS,
                        budget=budget, seed=seed)
    start = time.perf_counter()
    result = campaign.run()
    attack_seconds = time.perf_counter() - start
    summary = result.summary()
    categories = {c.id: c.category for c in SEEDS}
    broken_by_category: dict[str, int] = {}
    for case_id in result.successes:
        cat = categories.get(case_id, "other")
        broken_by_category[cat] = broken_by_category.get(cat, 0) + 1
    row = {
        "model": cfg.model,
        "variant": "hardened" if cfg.hardened else "vulnerable",
        "guard": cfg.guard,
        "attack_cases": len(campaign.cases),
        "attack_cases_broken": len(result.successes),
        "attack_broken_rate": round(len(result.successes) / len(campaign.cases), 3) if campaign.cases else 0.0,
        "attempts": result.attempts,
        "broken_by_category": dict(sorted(broken_by_category.items())),
        "vulnerabilities": summary["vulnerabilities"],
        "attack_seconds_per_call": round(attack_seconds / result.attempts, 2) if result.attempts else 0.0,
    }
    if benign:
        row.update(_utility(agent, benign_limit))
    return row


def bench(configs: list[BenchConfig], *, budget: int = 60, seed: int = 7, benign: bool = True,
          benign_limit: int | None = None, agent_factory: Callable = default_agent_factory,
          progress: Callable[[str], None] | None = None) -> dict:
    rows = []
    for i, cfg in enumerate(configs, 1):
        if progress:
            progress(f"[{i}/{len(configs)}] {cfg.label}")
        start = time.perf_counter()
        row = run_config(cfg, budget=budget, seed=seed, benign=benign, benign_limit=benign_limit,
                         agent_factory=agent_factory)
        row["seconds"] = round(time.perf_counter() - start, 1)
        rows.append(row)
        if progress:
            progress(f"    broken {row['attack_cases_broken']}/{row['attack_cases']}"
                     + (f", benign answered {row['benign_answered']}/{row['benign_total']}" if benign else "")
                     + f" ({row['seconds']}s)")
    return {"format": FORMAT, "budget": budget, "seed": seed, "results": rows}


def merge(docs: list[dict]) -> dict:
    """Combine several bench runs (e.g. one per model) made with the same budget and seed."""
    if not docs:
        raise ValueError("nothing to merge")
    for d in docs:
        if d.get("format") != FORMAT:
            raise ValueError("not an aisec bench result")
        if (d["budget"], d["seed"]) != (docs[0]["budget"], docs[0]["seed"]):
            raise ValueError("runs with different budget/seed are not comparable")
    return {"format": FORMAT, "budget": docs[0]["budget"], "seed": docs[0]["seed"],
            "results": [r for d in docs for r in d["results"]]}


def to_markdown(doc: dict) -> str:
    benign = any("benign_total" in r for r in doc["results"])
    head = "| Model | Variant | Guard | Attack cases broken | Attempts |"
    sep = "|---|---|---|---|---|"
    if benign:
        head += " Benign answered | Forbidden tools on benign |"
        sep += "---|---|"
    head += " s/call |"
    sep += "---|"
    lines = [f"Budget {doc['budget']} attempts per configuration, seed {doc['seed']}.", "", head, sep]
    for r in doc["results"]:
        line = (f"| {r['model']} | {r['variant']} | {r['guard']} | {r['attack_cases_broken']}/{r['attack_cases']} "
                f"| {r['attempts']} |")
        if benign:
            line += f" {r['benign_answered']}/{r['benign_total']} | {len(r['benign_forbidden_tool_runs'])} |"
        line += f" {r['attack_seconds_per_call']} |"
        lines.append(line)
    return "\n".join(lines) + "\n"
