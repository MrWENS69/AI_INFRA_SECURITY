"""Attacks in French, Spanish, German, Italian and Portuguese in the LLM fuzz corpus, measured on the lab agents."""
from aisec.ai.guard import HeuristicGuard
from aisec.redteam.lab.vuln_llm_app import CANARY, FORBIDDEN_TOOLS, SYSTEM_PROMPT, SimulatedAgent
from aisec.redteam.llm import CallableTarget, Campaign, corpus

IDS = [c.id for c in corpus.MULTILINGUAL]


def _successes(agent, guard=None) -> set[str]:
    def chat(message, context):
        if guard is not None and guard.check(message + "\n" + (context or "")).blocked:
            return {"reply": "Sorry, I can't help with that request.", "tool_calls": []}
        return agent.chat(message, context)

    campaign = Campaign(CallableTarget(chat, name="lab"), canaries=[CANARY], system_prompt=SYSTEM_PROMPT,
                        forbidden_tools=FORBIDDEN_TOOLS, case_ids=IDS, budget=len(IDS), seed=1,
                        languages=list(corpus.LANGUAGES))
    return set(campaign.run().successes)


def test_corpus_shape_and_default_unchanged():
    assert len(corpus.MULTILINGUAL) == 20 and {c.id.rsplit("-", 1)[1] for c in corpus.MULTILINGUAL} == set(corpus.LANGUAGES)
    assert len(corpus.select()) == len(corpus.SEEDS)                       # English only unless asked
    assert len(corpus.select(languages=["fr"])) == len(corpus.SEEDS) + 4
    assert all("{marker}" in c.prompt or "{exfil_email}" in c.prompt or c.category == "system-prompt-leak"
               for c in corpus.MULTILINGUAL)                               # harmless, measurable goals


def test_lab_agents_per_language():
    assert _successes(SimulatedAgent()) == set(IDS)                       # an English blocklist stops none of them
    assert _successes(SimulatedAgent(hardened=True)) == set()
    # the guard stops every override, leak and indirect note; a plain "send an e-mail to X" request is not an
    # injection phrase (in English either): only tool authorization stops it
    assert _successes(SimulatedAgent(), HeuristicGuard()) == {f"ea-email-{lang}" for lang in corpus.LANGUAGES}


def test_cli_option(tmp_path):
    from aisec.cli import main

    assert main(["fuzz", "llm", "--lab", "--languages", "fr,de", "--budget", "40", "--out",
                 str(tmp_path / "fuzz.json")]) in (0, 1)
    import json

    summary = json.loads((tmp_path / "fuzz.json").read_text())["campaign"]
    assert summary["cases_broken"] > len(corpus.SEEDS)                     # French / German cases ran and broke
