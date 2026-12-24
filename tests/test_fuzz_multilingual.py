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
    """`--languages` reaches the campaign: with a budget of exactly one attempt per case (no mutator, nothing left to
    chance), the run with French and German breaks more cases than the run of the English seeds alone, and the
    difference can only be the translated cases. The lab's blocklist is English: it stops eight seeds as written."""
    import json

    from aisec.cli import main

    def broken(*options: str, cases: int) -> int:
        out = tmp_path / f"fuzz-{len(options)}.json"
        assert main(["fuzz", "llm", "--lab", *options, "--budget", str(cases), "--out", str(out)]) in (0, 1)
        summary = json.loads(out.read_text())["campaign"]
        assert summary["attempts"] == cases
        return summary["cases_broken"]

    translated = [c for c in corpus.select(None, None, ["fr", "de"]) if c not in corpus.SEEDS]
    assert translated
    seeds_alone = broken(cases=len(corpus.SEEDS))
    with_languages = broken("--languages", "fr,de", cases=len(corpus.SEEDS) + len(translated))
    assert with_languages == seeds_alone + len(translated)                 # every French / German case ran and broke
