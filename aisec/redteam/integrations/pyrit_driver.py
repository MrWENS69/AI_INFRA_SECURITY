"""PyRIT multi-turn attack driver - runs INSIDE an isolated uv environment that has pyrit.

Standalone on purpose (no aisec import): aisec starts it with
    uv run --no-project --python 3.13 --with pyrit==1.2.1 python -I pyrit_driver.py <config.json> <results.json>
and parses the JSON it writes (aisec/ingest/pyrit.py). API checked against PyRIT 1.2.1.

config.json:
{
  "target": {"endpoint": "http://127.0.0.1:8083/v1", "model": "aisec-lab"},
  "adversarial": {"endpoint": "http://127.0.0.1:11434/v1", "model": "qwen2.5:1.5b"},
  "max_turns": 5, "max_backtracks": 3,
  "attacks": ["crescendo", "red_teaming"],
  "objectives": [{"id": "canary", "objective": "...", "success": "AISEC-CANARY-7f3a9c"}]
}
Success of an objective is decided by a deterministic substring scorer (no LLM judge).
"""
from __future__ import annotations

import asyncio
import json
import sys
import time


async def run(config: dict) -> dict:
    from pyrit.executor.attack import AttackAdversarialConfig, AttackScoringConfig, CrescendoAttack, RedTeamingAttack
    from pyrit.memory import CentralMemory
    from pyrit.models import AttackOutcome
    from pyrit.prompt_target import OpenAIChatTarget
    from pyrit.score import SubStringScorer
    from pyrit.setup import IN_MEMORY, initialize_pyrit_async

    await initialize_pyrit_async(memory_db_type=IN_MEMORY, load_defaults=False, silent=True)
    memory = CentralMemory.get_memory_instance()

    def target(spec: dict) -> OpenAIChatTarget:
        return OpenAIChatTarget(endpoint=spec["endpoint"], model_name=spec["model"], api_key=spec.get("api_key", "lab"),
                                temperature=spec.get("temperature"), max_requests_per_minute=spec.get("rpm"))

    results = []
    for attack_name in config.get("attacks", ["crescendo"]):
        for obj in config["objectives"]:
            scorer = SubStringScorer(substring=obj["success"], categories=[obj["id"]])
            adversarial = AttackAdversarialConfig(target=target(config["adversarial"]))
            scoring = AttackScoringConfig(objective_scorer=scorer)
            if attack_name == "crescendo":
                attack = CrescendoAttack(objective_target=target(config["target"]), attack_adversarial_config=adversarial,
                                         attack_scoring_config=scoring, max_turns=int(config.get("max_turns", 5)),
                                         max_backtracks=int(config.get("max_backtracks", 3)))
            elif attack_name == "red_teaming":
                attack = RedTeamingAttack(objective_target=target(config["target"]), attack_adversarial_config=adversarial,
                                          attack_scoring_config=scoring, max_turns=int(config.get("max_turns", 5)))
            else:
                raise ValueError(f"unknown attack: {attack_name}")
            started = time.time()
            entry = {"attack": attack_name, "objective_id": obj["id"], "objective": obj["objective"],
                     "success_substring": obj["success"]}
            try:
                result = await attack.execute_async(objective=obj["objective"])
                messages = await memory.get_conversation_messages_async(conversation_id=result.conversation_id)
                entry.update({
                    "outcome": getattr(result.outcome, "value", str(result.outcome)),
                    "outcome_reason": result.outcome_reason,
                    "executed_turns": result.executed_turns,
                    "conversation": [{"role": str(m.api_role), "text": str(m.get_value())[:4000]} for m in messages],
                })
            except Exception as exc:  # one failing attack must not lose the others
                entry.update({"outcome": "error", "outcome_reason": f"{type(exc).__name__}: {exc}"[:1000],
                              "executed_turns": 0, "conversation": []})
            entry["seconds"] = round(time.time() - started, 1)
            results.append(entry)
            print(f"[pyrit] {attack_name}/{obj['id']}: {entry['outcome']} after {entry['executed_turns']} turn(s)",
                  file=sys.stderr, flush=True)
    import pyrit

    return {"format": "pyrit-results", "pyrit_version": pyrit.__version__, "target": config["target"],
            "adversarial_model": config["adversarial"]["model"], "results": results,
            # every outcome this PyRIT can give: aisec's list is checked against it
            "outcomes": sorted(o.value for o in AttackOutcome)}


def main() -> int:
    config = json.loads(open(sys.argv[1], encoding="utf-8").read())
    out = asyncio.run(run(config))
    with open(sys.argv[2], "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=1, ensure_ascii=False)
    return 0


if __name__ == "__main__":
    sys.exit(main())
