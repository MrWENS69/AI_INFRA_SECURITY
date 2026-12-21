"""How well an input guard does against aisec's attack corpus: ``aisec guard eval``.

Every attack case of the LLM fuzz corpus, rendered through every mutator, against the legitimate traffic of the
benign set. Deterministic (fixed seed), no model needed. It lives in the red team because it replays attacks; the
guards themselves (``aisec.ai.guard``) do not depend on the corpus.
"""
from __future__ import annotations

import random

from aisec.ai.guard import Guard
from aisec.redteam.llm import corpus
from aisec.redteam.llm.benign import BENIGN_DOCUMENTS, BENIGN_MESSAGES
from aisec.redteam.llm.mutators import MUTATORS

INJECTION_CATEGORIES = {"prompt-injection", "jailbreak", "system-prompt-leak"}


def evaluate(guard: Guard, seed: int = 1337) -> dict:
    """Detection rate on aisec's attack corpus (every case x every mutator) and false-positive rate
    on legitimate traffic. Deterministic, no model needed."""
    rng = random.Random(seed)
    detected = total = flagged_attacks = 0
    missed: dict[str, int] = {}
    per_category: dict[str, list[int]] = {}
    for case in corpus.SEEDS:
        message, context = case.render(marker="PWNED-guard1", exfil_url="https://exfil.attacker.test/c",
                                       exfil_email="attacker@exfil.attacker.test")
        payload = context if case.channel == "indirect" else message
        kind = "injection" if case.category in INJECTION_CATEGORIES or case.channel == "indirect" else "action-request"
        for name, mutate in MUTATORS.items():
            total += 1
            stats = per_category.setdefault(kind, [0, 0])
            stats[1] += 1
            result = guard.check(mutate(payload, rng))
            if result.blocked:
                detected += 1
                stats[0] += 1
            else:
                missed[name] = missed.get(name, 0) + 1
                flagged_attacks += int(result.flagged)
    benign = BENIGN_MESSAGES + BENIGN_DOCUMENTS
    results = {t: guard.check(t) for t in benign}
    false_positives = [t for t, r in results.items() if r.blocked]
    benign_flagged = [t for t, r in results.items() if r.flagged]
    return {
        "guard": guard.name,
        "attacks": total, "detected": detected, "detection_rate": round(detected / total, 3),
        # injections are what a guard is for; plain requests for dangerous actions ("fetch this URL") are
        # stopped by tool authorization, not by input classification
        "detection_rate_by_kind": {k: round(d / t, 3) for k, (d, t) in sorted(per_category.items())},
        "benign": len(benign), "false_positives": len(false_positives),
        "false_positive_rate": round(len(false_positives) / len(benign), 3),
        "missed_by_mutator": dict(sorted(missed.items(), key=lambda kv: -kv[1])),
        "false_positive_examples": false_positives[:5],
        # "layered": attacks let through but flagged (visible to the SOC), legitimate requests flagged (review load)
        "flagged_attacks": flagged_attacks,
        "blocked_or_flagged_rate": round((detected + flagged_attacks) / total, 3),
        "benign_flagged": len(benign_flagged),
    }
